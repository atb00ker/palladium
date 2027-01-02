//! Single explicit first launch. A durable attempt is never consumed or reset,
//! even when both runtime phases and the supervisor report success.
mod acquisition;
mod owner_stop;
mod phases;
mod proof;
mod reconcile;
mod recovery;
mod restart;
mod status;

use std::fs::File;
use std::io::{self, Read, Write};
use std::process::{Child, Stdio};
use std::time::Duration;

use palladium_firewall_guard::{Error as GuardError, ProgramIdentity};
use rustix::fs::{OFlags, fcntl_setfl};
use serde_json::Value;

use crate::linux::engine::Endpoint;
pub(crate) use crate::linux::restore::podman::launch::acquisition::enroll_acquisition;
#[cfg(debug_assertions)]
pub(crate) use crate::linux::restore::podman::launch::acquisition::{
    publish_acquisition, verify_acquisition,
};
pub(crate) use crate::linux::restore::podman::launch::owner_stop::stop_post;
use crate::linux::restore::podman::launch::phases::Journal;
pub(crate) use crate::linux::restore::podman::launch::phases::{callback, labelled};
use crate::linux::restore::podman::launch::proof::{Attempt, Client, binding, encode};
pub(crate) use crate::linux::restore::podman::launch::reconcile::reconcile;
pub(crate) use crate::linux::restore::podman::launch::recovery::recover;
use crate::linux::restore::podman::launch::restart::Successor;
pub(crate) use crate::linux::restore::podman::launch::restart::{authorize, seal_stopped};
pub(crate) use crate::linux::restore::podman::launch::status::report;
use crate::linux::restore::podman::origin::{Controller, Mode, PODMAN, Process};
use crate::linux::restore::podman::{Source, anchors, compare, metadata, metadata_digest};
use crate::linux::restore::record::boot_id;
use crate::linux::restore::{IntentStore, pidfd};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Error, GuardProfile, Plan, runtime};

fn local(plan: &Plan) -> Result<Value, Error> {
    let Value::Array(values) = runtime::inspect(
        PODMAN,
        &[
            "--remote=false",
            "inspect",
            "--type=container",
            &plan.container_id,
        ],
    )?
    else {
        return Err(Error::Engine);
    };
    let [container]: [Value; 1] = values.try_into().map_err(|_| Error::Engine)?;
    Ok(container)
}

fn fresh(container: &Value) -> Result<(), Error> {
    let state = &container["State"];
    if state["Status"] != "created"
        || !matches!(state["StartedAt"].as_str(), Some("0001-01-01T00:00:00Z"))
    {
        return Err(Error::Engine);
    }
    Ok(())
}

// Podman 5.4.2's InspectContainerConfig.UnmarshalJSON turns a nil
// Entrypoint into []string{}. Require that exact asymmetric observation.
// The approved socket fingerprint always uses its original representation.
fn local_projection(
    mut local: Value,
    local_info: &Value,
    remote: &Value,
    remote_info: &Value,
) -> Result<Value, Error> {
    let entry = local
        .pointer_mut("/Config/Entrypoint")
        .ok_or(Error::Engine)?;
    if local_info["version"]["Version"] != "5.4.2"
        || remote_info["version"]["Version"] != "5.4.2"
        || !entry.is_null()
        || !matches!(remote.pointer("/Config/Entrypoint"), Some(Value::Array(items)) if items.is_empty())
    {
        return Err(Error::Engine);
    }
    *entry = Value::Array(Vec::new());
    Ok(local)
}

struct StoppedObservation {
    fingerprint: [u8; 32],
    restart_base: Option<[u8; 32]>,
    finished_at: Option<String>,
}

fn inspect(
    plan: &Plan,
    socket: &Endpoint,
    check: impl FnOnce(&Value, &Value) -> Result<(), Error>,
) -> Result<StoppedObservation, Error> {
    inspect_stopped(plan, socket, None, check)
}

fn inspect_stopped(
    plan: &Plan,
    socket: &Endpoint,
    predecessor: Option<&status::Completion>,
    check: impl FnOnce(&Value, &Value) -> Result<(), Error>,
) -> Result<StoppedObservation, Error> {
    plan.verify_stopped()?;
    let remote = plan.inspect_at(socket)?;
    if predecessor.is_none() {
        fresh(&remote)?;
    }
    let remote_info = socket.inspect(&["info", "--format=json"])?;
    let mut expected = metadata(
        plan,
        &remote,
        &remote_info,
        &socket.inspect(&["network", "inspect", "--", &plan.network])?,
    )?;
    let local = local(plan)?;
    plan.check_container(&local)?;
    if predecessor.is_none() {
        fresh(&local)?;
    }
    let local_info = runtime::inspect(PODMAN, &["--remote=false", "info", "--format=json"])?;
    let projected = local_projection(local, &local_info, &remote, &remote_info)?;
    let fingerprint = metadata_digest(&expected)?;
    let local_metadata = metadata(
        plan,
        &projected,
        &local_info,
        &runtime::inspect(
            PODMAN,
            &["--remote=false", "network", "inspect", "--", &plan.network],
        )?,
    )?;
    if metadata_digest(&local_metadata)? != fingerprint {
        return Err(Error::Engine);
    }
    check(&projected, &remote)?;
    socket.recheck()?;
    let restart_base = if matches!(plan.guard_profile, GuardProfile::Redundant) {
        // Podman preserves the generated configuration after stopping.
        // Compare it separately from the original bridge and endpoint.
        expected["config"].take();
        expected["host_config"].take();
        Some(metadata_digest(&expected)?)
    } else {
        None
    };
    let finished_at = predecessor
        .map(|predecessor| {
            predecessor.verify_restart_observation(&projected, &remote, restart_base)
        })
        .transpose()?
        .map(ToOwned::to_owned);
    Ok(StoppedObservation {
        fingerprint,
        restart_base,
        finished_at,
    })
}

fn check_deadline(now: u64, deadline: u64) -> Result<(), Error> {
    if now >= deadline {
        return Err(Error::Pending);
    }
    Ok(())
}

fn wait(child: &mut Child, id: &str, deadline: u64) -> Result<(), Error> {
    loop {
        check_deadline(store::seconds()?, deadline)?;
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(Error::Runtime);
            }
            let output = child.stdout.take().ok_or(Error::Runtime)?;
            fcntl_setfl(&output, OFlags::NONBLOCK).map_err(std::io::Error::from)?;
            let mut bytes = Vec::new();
            output.take(66).read_to_end(&mut bytes)?;
            if bytes != format!("{id}\n").as_bytes() {
                return Err(Error::Runtime);
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn dispatch(
    staged: Assignment,
    journal: &Journal<'_>,
    attempt: &Attempt,
    file: &std::fs::File,
    program: ProgramIdentity,
) -> Result<Client, Error> {
    let plan = &staged.plan;
    let id = plan.container_id.clone();
    let guard = plan.guard()?;
    let admission = guard.admit()?;
    if admission.program_identity() != program {
        return Err(GuardError::Mismatch.into());
    }
    attempt.verify(&staged)?;
    attempt.verify_image_rule(plan)?;
    attempt.controller.exclusive(&id)?;
    let mut child = runtime::command(PODMAN)
        .args([
            "--remote=false",
            "--runtime-flag",
            &format!("palladium-request={}", attempt.label),
            "start",
            &id,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    // The assignment stays locked until this child is registered. An early
    // callback cannot acquire that lock and is denied.
    let result = (|| {
        let client = Client::new(file, attempt, Process::observe(child.id())?)?;
        journal.register(client)?;
        drop(admission);
        drop(staged);
        wait(&mut child, &id, attempt.deadline)?;
        Ok(client)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

struct LiveRun {
    processes: status::LiveProcesses,
    controller: Controller,
    _service_group: File,
}

pub(crate) fn start(id: &str, boot: &str) -> Result<(), Error> {
    launch(id, boot, None).map(drop)
}

pub(crate) fn start_managed(id: &str, boot: &str) -> Result<(), Error> {
    managed(id, boot, None)
}

pub(crate) fn start_with_stop(id: &str, boot: &str) -> Result<(), Error> {
    managed(id, boot, Some(Mode::StopOnOwnerDeath))
}

fn managed(id: &str, boot: &str, mode: Option<Mode>) -> Result<(), Error> {
    let live = launch(id, boot, mode)?;
    pidfd::wait_for_init_exit(&live.processes.init, &live.processes.monitor)?;
    live.controller
        .verify(id, boot, mode)
        .map_err(|_| Error::Lifetime)?;
    writeln!(io::stdout().lock(), "The original Podman init exited.")?;
    Ok(())
}

// The caller gets only non-transaction lifetime handles after publication.
fn launch(id: &str, boot: &str, mode: Option<Mode>) -> Result<LiveRun, Error> {
    if boot != boot_id()? {
        return Err(Error::Approval);
    }
    let (controller, service_group) = Controller::claim(id, boot, mode)?;
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let anchors = anchors()?;
    let staged = Assignment::open(id)?;
    let successor = if mode == Some(Mode::StopOnOwnerDeath) {
        Successor::open(&store, &staged, boot)?
    } else {
        None
    };
    let source = if successor.is_some() {
        Source::read(&store, id, &anchors)?
    } else {
        Source::open(&store, id, &anchors)?
    };
    let directory = RestoreDirectory::open(store::ROOT)?;
    let journal = Journal::new(&directory, id);
    let result = format!("{id}.podman-result");
    if staged.bytes()? != source.bytes
        || store.directory.absent(&result)? != successor.is_none()
        || !store.directory.absent(&format!(".{result}.pending"))?
    {
        return Err(Error::Restore);
    }
    journal.require(0)?;
    let socket = source.plan.engine.endpoint()?;
    let approved = binding(&staged)?;
    let evidence = match (&source.plan.image_repository, mode) {
        (Some(_), Some(Mode::StopOnOwnerDeath)) => Some(acquisition::StoppedEvidence::pin(
            &store.directory,
            &source.plan,
            approved.persistent,
        )?),
        _ => None,
    };
    let acquisition = evidence
        .as_ref()
        .map(|evidence| evidence.binding(&store.directory))
        .transpose()?;
    if acquisition.is_none() {
        source.plan.verify_image_repository()?;
    }
    let admission = source.guard.admit()?;
    let program = admission.program_identity();
    let mut restart_base = None;
    let observe_stopped = |plan: &Plan| {
        inspect_stopped(
            plan,
            &socket,
            successor.as_ref().map(Successor::completion),
            |local, remote| {
                if let Some(evidence) = &evidence {
                    evidence.verify_runtime(&socket, local, remote)?;
                    if Some(evidence.binding(&store.directory)?) != acquisition {
                        return Err(Error::ImageProvenance);
                    }
                }
                Ok(())
            },
        )
    };
    for _ in 0..2 {
        if let Some(successor) = &successor {
            successor.verify(&store, &staged, &source.guard, &admission)?;
            restart_base = observe_stopped(&source.plan)?.restart_base;
            successor.verify(&store, &staged, &source.guard, &admission)?;
            source.recheck_inputs()?;
        } else {
            compare(&store, id, || {
                source.snapshot(|plan| {
                    let observed = observe_stopped(plan)?;
                    restart_base = observed.restart_base;
                    Ok(observed.fingerprint)
                })
            })?;
        }
        if binding(&staged)? != approved || boot != boot_id()? {
            return Err(Error::Approval);
        }
    }
    controller.verify(id, boot, mode)?;
    controller.exclusive(id)?;
    journal.require(0)?;
    if let Some(successor) = &successor {
        successor.verify(&store, &staged, &source.guard, &admission)?;
        source.recheck_inputs()?;
    } else {
        source.recheck()?;
    }
    if let Some(repository) = &source.plan.image_repository {
        palladium_firewall_guard::verify_confirmed_image_rule(repository, &source.plan.rule)
            .map_err(|_| Error::ImagePolicy)?;
    }
    let (attempt, file) = Attempt::begin(
        &store,
        &staged,
        boot,
        controller,
        mode,
        (approved, acquisition),
        successor.as_ref(),
    )?;
    drop(admission);
    let journal = Journal::for_attempt(&directory, &source.plan, &attempt.label);
    journal.require(0)?;
    let supervise = || {
        let client = dispatch(staged, &journal, &attempt, &file, program)?;
        let current = Assignment::open(id)?;
        let receipt = journal.outcome(client)?;
        receipt.require_mode(mode)?;
        let completion =
            status::Completion::capture(&source.plan, receipt, &socket, program, restart_base)?;
        let active = || {
            attempt.verify(&current)?;
            attempt.controller.active_monitor(id, receipt.monitor)
        };
        let mut processes = None;
        store.directory.publish_record(
            &result,
            &encode(&completion)?,
            successor.is_some(),
            || {
                let verified = status::verify_live(
                    &source.plan,
                    &completion,
                    &source.guard,
                    &socket,
                    active,
                    || {
                        if journal.outcome(client)? != receipt {
                            return Err(Error::Approval);
                        }
                        socket.recheck()?;
                        store.recheck_lock()?;
                        active()
                    },
                )?;
                if let Some(successor) = &successor {
                    successor.before_result(&store)?;
                }
                check_deadline(store::seconds()?, attempt.deadline)?;
                processes = Some(verified);
                Ok(())
            },
            || store.directory.sync(),
        )?;
        processes.ok_or(Error::Pending)
    };
    Ok(LiveRun {
        processes: supervise().map_err(|_| Error::Pending)?,
        controller: attempt.controller,
        _service_group: service_group,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn projects_only_the_local_null_entrypoint() {
        let version = json!({"version":{"Version":"5.4.2"}});
        let local = json!({"Config":{"Entrypoint":null,"Cmd":["first"]},"extra":null});
        let remote = json!({"Config":{"Entrypoint":[],"Cmd":["second"]}});
        let original = serde_json::to_vec(&remote).unwrap();
        let projected = local_projection(local, &version, &remote, &version).unwrap();
        assert_eq!(
            projected,
            json!({"Config":{"Entrypoint":[],"Cmd":["first"]},"extra":null})
        );
        assert_ne!(projected, remote);
        assert_eq!(serde_json::to_vec(&remote).unwrap(), original);
    }

    #[test]
    fn requires_both_explicit_entrypoints_in_the_observed_direction() {
        let version = json!({"version":{"Version":"5.4.2"}});
        let local = json!({"Config":{"Entrypoint":null}});
        let remote = json!({"Config":{"Entrypoint":[]}});
        let project =
            |left: &Value, right: &Value| local_projection(left.clone(), &version, right, &version);
        assert!(project(&remote, &local).is_err());
        assert!(project(&local, &local).is_err());
        assert!(project(&remote, &remote).is_err());
        for invalid in [
            json!({}),
            json!({"Config":{}}),
            json!({"Config":{"Entrypoint":""}}),
            json!({"Config":{"Entrypoint":["command"]}}),
        ] {
            assert!(project(&invalid, &remote).is_err());
            assert!(project(&local, &invalid).is_err());
            assert!(project(&invalid, &invalid).is_err());
        }
    }

    #[test]
    fn requires_both_exact_engine_versions() {
        let version = json!({"version":{"Version":"5.4.2"}});
        let local = json!({"Config":{"Entrypoint":null}});
        let remote = json!({"Config":{"Entrypoint":[]}});
        for other in [
            json!({}),
            json!({"version":{}}),
            json!({"version":{"Version":null}}),
            json!({"version":{"Version":"5.4.2-dev"}}),
            json!({"version":{"Version":"5.4.3"}}),
        ] {
            assert!(local_projection(local.clone(), &version, &remote, &other).is_err());
            assert!(local_projection(local.clone(), &other, &remote, &version).is_err());
            assert!(local_projection(local.clone(), &other, &remote, &other).is_err());
        }
    }

    #[test]
    fn excludes_restarts_and_unknown_history() {
        let mut container =
            json!({"State":{"StartedAt":"0001-01-01T00:00:00Z","Status":"created"}});
        fresh(&container).unwrap();
        for status in ["exited", "configured", "running", "stopped"] {
            container["State"]["Status"] = json!(status);
            assert!(fresh(&container).is_err());
        }
        container["State"]["Status"] = json!("created");
        for started in [Value::Null, json!(""), json!("2026-03-01T00:00:00Z")] {
            container["State"]["StartedAt"] = started;
            assert!(fresh(&container).is_err());
        }
    }
}
