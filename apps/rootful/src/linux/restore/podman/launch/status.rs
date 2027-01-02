//! Live init checks shared with the supervisor. The status command reads
//! completed records only and never acquires the launch lease.
use std::io::{self, Write};

use palladium_firewall_guard::{Guard, ProgramIdentity};
use rustix::fd::OwnedFd;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::linux::engine::Endpoint;
use crate::linux::restore::podman::launch::local;
use crate::linux::restore::podman::launch::phases::{Journal, Receipt};
use crate::linux::restore::podman::launch::proof::{Attempt, binding, decode};
use crate::linux::restore::podman::metadata_digest;
use crate::linux::restore::podman::origin::Mode;
use crate::linux::restore::{IntentStore, lease, pidfd};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Engine, Error, Plan};

const RECORDS: Error = Error::Observation("records_unverified");
const INIT: Error = Error::Observation("init_unverified");
const GUARD: Error = Error::Observation("guard_unverified");
const FRESHNESS_SECONDS: u64 = 15;
const RESULT_VERSION: u8 = 1;

fn matches_image_network(plan: &Plan, record: &Value) -> bool {
    record["Image"]
        .as_str()
        .is_some_and(|image| image.strip_prefix("sha256:").unwrap_or(image) == plan.image_id)
        && record["NetworkSettings"]["Networks"]
            .as_object()
            .is_some_and(|networks| networks.len() == 1 && networks.contains_key(&plan.network))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Completion {
    version: u8,
    pub(super) receipt: Receipt,
    started_at: String,
    program: [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    restart: Option<RestartComparison>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RestartComparison {
    stopped_base: [u8; 32],
    generated_config: [u8; 32],
}

fn generated_config(local: &Value, remote: &Value) -> Result<[u8; 32], Error> {
    let mut local = json!({"config":local["Config"], "host":local["HostConfig"]});
    let mut remote = json!({"config":remote["Config"], "host":remote["HostConfig"]});
    if local["config"]["Entrypoint"].is_null() && remote["config"]["Entrypoint"] == json!([]) {
        local["config"]["Entrypoint"] = json!([]);
    }
    if local != remote {
        return Err(Error::Engine);
    }
    remote.sort_all_objects();
    metadata_digest(&remote)
}

impl Completion {
    pub(super) fn capture(
        plan: &Plan,
        receipt: Receipt,
        socket: &Endpoint,
        program: ProgramIdentity,
        restart_base: Option<[u8; 32]>,
    ) -> Result<Self, Error> {
        let (local, remote) = running_records(plan, &receipt, socket)?;
        let restart = restart_base
            .map(|stopped_base| {
                Ok::<_, Error>(RestartComparison {
                    stopped_base,
                    generated_config: generated_config(&local, &remote)?,
                })
            })
            .transpose()?;
        Ok(Self {
            version: RESULT_VERSION,
            receipt,
            started_at: agreed_start(&local, &remote)?.to_owned(),
            program: receipt.client.program_comparison(program),
            restart,
        })
    }

    pub(super) fn from_record(bytes: &[u8]) -> Result<Self, Error> {
        let result: Self = decode(bytes).map_err(|_| RECORDS)?;
        if result.version != RESULT_VERSION || !valid_start(&result.started_at) {
            return Err(RECORDS);
        }
        Ok(result)
    }

    pub(super) fn verify_stop_target(
        &self,
        plan: &Plan,
        guard: &Guard,
        pid: u32,
    ) -> Result<(), Error> {
        self.receipt.check_placement(plan)?;
        self.receipt.check_private_pid_namespace()?;
        plan.expected(&plan.slice(), &plan.bundle())
            .verify_init_privileges(pid)?;
        let program = guard.verify_podman_init(self.receipt.process[2])?;
        self.verify_program(program)
    }

    fn verify_running(&self, plan: &Plan, socket: &Endpoint) -> Result<Value, Error> {
        checked_binding(
            &self.started_at,
            running_records(plan, &self.receipt, socket)?,
            |started_at| {
                plan.verify_podman_running(self.receipt.process[0], started_at, socket.identity())?;
                socket.recheck()
            },
        )
    }

    pub(super) fn stopped_finish(&self, plan: &Plan, socket: &Endpoint) -> Result<String, Error> {
        let remote = plan.inspect_at(socket)?;
        let local = local(plan)?;
        plan.check_container(&local)?;
        let finished = stopped_state(&self.started_at, &local, &remote)?;
        socket.recheck()?;
        Ok(finished.to_owned())
    }

    pub(super) fn verify_program(&self, program: ProgramIdentity) -> Result<(), Error> {
        if self.receipt.client.program_comparison(program) != self.program {
            return Err(GUARD);
        }
        Ok(())
    }

    pub(super) fn verify_restart_observation<'a>(
        &self,
        local: &Value,
        remote: &'a Value,
        stopped_base: Option<[u8; 32]>,
    ) -> Result<&'a str, Error> {
        let restart = self.restart.as_ref().ok_or(Error::Approval)?;
        let finished = stopped_state(&self.started_at, local, remote)?;
        if stopped_base != Some(restart.stopped_base)
            || generated_config(local, remote)? != restart.generated_config
        {
            return Err(Error::Restore);
        }
        Ok(finished)
    }

    pub(super) fn has_restart_comparison(&self) -> bool {
        self.restart.is_some()
    }

    pub(super) fn verify_stale_running(&self, plan: &Plan, socket: &Endpoint) -> Result<(), Error> {
        let remote = plan.record(socket)?;
        let local = local(plan)?;
        for record in [&local, &remote] {
            if !matches_image_network(plan, record)
                || record["State"]["ConmonPid"] != self.receipt.monitor.pid
                || record["HostConfig"]["RestartPolicy"]["Name"] != "no"
                || record["HostConfig"]["AutoRemove"] != false
            {
                return Err(Error::Engine);
            }
            self.receipt.running_metadata(plan, record)?;
        }
        if agreed_start(&local, &remote)? != self.started_at {
            return Err(INIT);
        }
        socket.recheck()
    }
}

fn running_records(
    plan: &Plan,
    receipt: &Receipt,
    socket: &Endpoint,
) -> Result<(Value, Value), Error> {
    let remote = plan.record(socket)?;
    let local = local(plan)?;
    for record in [&local, &remote] {
        if !matches_image_network(plan, record) {
            return Err(Error::Engine);
        }
        receipt.running(plan, record)?;
    }
    socket.recheck()?;
    Ok((local, remote))
}

fn valid_start(started_at: &str) -> bool {
    (1..=64).contains(&started_at.len()) && !started_at.starts_with("0001-")
}

fn agreed_start<'a>(local: &Value, remote: &'a Value) -> Result<&'a str, Error> {
    let started_at = remote["State"]["StartedAt"].as_str().ok_or(INIT)?;
    if local["State"]["StartedAt"] != started_at || !valid_start(started_at) {
        return Err(INIT);
    }
    Ok(started_at)
}

fn stopped_state<'a>(original: &str, local: &Value, remote: &'a Value) -> Result<&'a str, Error> {
    let local_state = &local["State"];
    let remote_state = &remote["State"];
    let finished = remote_state["FinishedAt"].as_str().ok_or(INIT)?;
    if agreed_start(local, remote)? != original
        || !valid_start(finished)
        || local_state["FinishedAt"] != finished
        || [local_state, remote_state]
            .iter()
            .any(|state| !matches!(state["Status"].as_str(), Some("exited" | "stopped")))
    {
        return Err(INIT);
    }
    Ok(finished)
}

fn checked_binding(
    original: &str,
    (local, remote): (Value, Value),
    verify: impl FnOnce(&str) -> Result<(), Error>,
) -> Result<Value, Error> {
    let started_at = agreed_start(&local, &remote)?;
    if started_at != original {
        return Err(INIT);
    }
    verify(started_at)?;
    Ok(remote)
}

fn check_process(plan: &Plan, receipt: &Receipt, pid: u32) -> Result<(), Error> {
    let (bundle, config) = plan.config()?;
    if config != receipt.config {
        return Err(Error::Isolation);
    }
    plan.isolate(&bundle)?;
    plan.expected(&plan.slice(), &plan.bundle())
        .verify_init_privileges(pid)?;
    Ok(())
}

pub(super) fn with_records<T>(
    store: &IntentStore,
    staged: &Assignment,
    mode: Option<Mode>,
    use_records: impl FnOnce(&Completion, &dyn Fn() -> Result<Attempt, Error>) -> Result<T, Error>,
) -> Result<T, Error> {
    let plan = &staged.plan;
    let id = &plan.container_id;
    if plan.engine != Engine::Podman {
        return Err(RECORDS);
    }
    let directory = RestoreDirectory::open(store::ROOT)?;
    let marker = lease::marker(id);
    let file = store.completed(&marker)?;
    let bytes = store::read(&file, 4096)?;
    let result = format!("{id}.podman-result");
    let outcome = store.completed(&result)?;
    let raw = store::read(&outcome, 4096)?;
    let completion = Completion::from_record(&raw)?;
    let receipt = completion.receipt;
    receipt.require_mode(mode)?;
    let records = || {
        let attempt = receipt
            .client
            .completed(&file, &bytes, plan, binding(staged)?, mode)?;
        let journal = Journal::for_attempt(&directory, plan, &attempt.label);
        if journal.outcome(receipt.client)? != receipt {
            return Err(RECORDS);
        }
        store.recheck(&marker, &file, 4096, &bytes)?;
        store.recheck(&result, &outcome, 4096, &raw)?;
        Ok(attempt)
    };
    use_records(&completion, &records)
}

fn observe(store: &IntentStore, staged: &Assignment) -> Result<(), Error> {
    let plan = &staged.plan;
    with_records(store, staged, None, |completion, records| {
        let controller = records()?.controller;
        let socket = plan.engine.endpoint().map_err(|_| INIT)?;
        verify_live(
            plan,
            completion,
            &plan.guard()?,
            &socket,
            || controller.completed(&plan.container_id, completion.receipt.monitor),
            || {
                records()?;
                socket.recheck().map_err(|_| INIT)
            },
        )
        .map(drop)
    })
}

fn stable<T: Eq>(
    check: impl Fn() -> Result<Value, Error>,
    guard: impl Fn() -> Result<T, Error>,
    expected: T,
    records: impl FnOnce() -> Result<(), Error>,
) -> Result<Value, Error> {
    check().map_err(|_| INIT)?;
    if guard().map_err(|_| GUARD)? != expected {
        return Err(GUARD);
    }
    let last = check().map_err(|_| INIT)?;
    if guard().map_err(|_| GUARD)? != expected {
        return Err(GUARD);
    }
    records()?;
    Ok(last)
}

pub(super) struct LiveProcesses {
    pub(super) init: OwnedFd,
    pub(super) monitor: OwnedFd,
}

pub(super) fn verify_live(
    plan: &Plan,
    completion: &Completion,
    guard: &Guard,
    socket: &Endpoint,
    controller: impl Fn() -> Result<(), Error>,
    records: impl FnOnce() -> Result<(), Error>,
) -> Result<LiveProcesses, Error> {
    let receipt = &completion.receipt;
    let pid = u32::try_from(receipt.process[0])
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or(INIT)?;
    let init = pidfd::pin(pid).map_err(|_| INIT)?;
    let monitor = pidfd::pin(receipt.monitor.pid).map_err(|_| INIT)?;
    let last = stable(
        || {
            let record = completion.verify_running(plan, socket)?;
            controller()?;
            check_process(plan, receipt, pid)?;
            pidfd::alive(&init)?;
            pidfd::alive(&monitor)?;
            Ok(record)
        },
        || {
            let program = guard.verify_podman_init(receipt.process[2])?;
            Ok(receipt.client.program_comparison(program))
        },
        completion.program,
        records,
    )?;
    receipt.running(plan, &last).map_err(|_| INIT)?;
    pidfd::alive(&init).map_err(|_| INIT)?;
    pidfd::alive(&monitor).map_err(|_| INIT)?;
    Ok(LiveProcesses { init, monitor })
}

fn observe_fresh(
    mut clock: impl FnMut() -> Result<u64, Error>,
    read: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let started = clock();
    // Preserve the original observation error even if the first clock read failed.
    read().map_err(|error| match error {
        Error::Pending => Error::Observation("busy"),
        Error::Observation(_) => error,
        _ => RECORDS,
    })?;
    let started = started.map_err(|_| INIT)?;
    let deadline = started.checked_add(FRESHNESS_SECONDS).ok_or(INIT)?;
    let finished = clock().map_err(|_| INIT)?;
    if finished < started || finished >= deadline {
        return Err(INIT);
    }
    Ok(())
}

pub(crate) fn report(id: &str) -> Result<(), Error> {
    observe_fresh(store::seconds, || {
        let store = IntentStore::existing(IntentStore::directory()?, id)?;
        let staged = Assignment::open(id)?;
        observe(&store, &staged)
    })?;
    writeln!(
        io::stdout().lock(),
        "init_guard_observed Current binding, init and effective egress matched during inspection. No launch authorized."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::linux::fixture;
    use crate::linux::restore::podman::launch::proof::encode;

    fn completed() -> Completion {
        let receipt = serde_json::from_value(json!({
            "client": {"digest": vec![1; 32], "marker": [1, 2], "child": {"pid": 40, "directory": [1, 3]}},
            "config": vec![2; 32], "process": [41, 2, 3], "network": [2, 4],
            "monitor": {"pid": 42, "directory": [3, 4]},
        })).unwrap();
        Completion {
            version: RESULT_VERSION,
            receipt,
            started_at: "2026-01-01T00:00:00Z".into(),
            program: [91; 32],
            restart: None,
        }
    }

    #[test]
    fn recovery_stop_requires_the_original_finished_workload() {
        let started = "2026-01-01T00:00:00Z";
        let sample = json!({"State": {
            "Status": "exited", "StartedAt": started, "FinishedAt": "2026-01-01T00:00:04Z"
        }});
        assert!(stopped_state(started, &sample, &sample).is_ok());
        for (field, value) in [
            ("Status", "created"),
            ("Status", "running"),
            ("StartedAt", "2026-01-01T00:00:01Z"),
            ("FinishedAt", "2026-01-01T00:00:05Z"),
            ("FinishedAt", "0001-01-01T00:00:00Z"),
        ] {
            let mut changed = sample.clone();
            changed["State"][field] = json!(value);
            assert!(stopped_state(started, &sample, &changed).is_err());
            assert!(stopped_state(started, &changed, &sample).is_err());
        }
    }

    #[test]
    fn restart_requires_both_the_original_base_and_generated_settings() {
        let mut completion = completed();
        let state = json!({
            "Status": "exited", "StartedAt": completion.started_at,
            "FinishedAt": "2026-01-01T00:00:04Z"
        });
        let local = json!({"State":state, "Config":{"Entrypoint":null,"Env":["HOME=/root"]}});
        let remote = json!({"State":state, "Config":{"Entrypoint":[],"Env":["HOME=/root"]}});
        completion.restart = Some(RestartComparison {
            stopped_base: [51; 32],
            generated_config: generated_config(&local, &remote).unwrap(),
        });
        assert!(
            completion
                .verify_restart_observation(&local, &remote, Some([51; 32]))
                .is_ok()
        );
        assert!(
            completion
                .verify_restart_observation(&local, &remote, Some([50; 32]))
                .is_err()
        );
        let mut changed = remote.clone();
        changed["Config"]["Env"] = json!(["HOME=/other"]);
        assert!(
            completion
                .verify_restart_observation(&changed, &changed, Some([51; 32]))
                .is_err()
        );
    }

    #[test]
    fn completion_requires_the_canonical_versioned_evidence() {
        let mut original = completed();
        let bytes = encode(&original).unwrap();
        let decoded = Completion::from_record(&bytes).unwrap();
        assert_eq!(decoded.receipt, original.receipt);
        assert_eq!(decoded.started_at, original.started_at);
        assert_eq!(decoded.program, original.program);
        assert_eq!(encode(&decoded).unwrap(), bytes);

        let mut noncanonical = bytes.clone();
        noncanonical.push(b'\n');
        let legacy = encode(&original.receipt).unwrap();
        original.version += 1;
        let unsupported = encode(&original).unwrap();
        original.version = RESULT_VERSION;
        original.started_at = "0001-01-01T00:00:00Z".into();
        let invalid_start = encode(&original).unwrap();
        for input in [legacy, unsupported, noncanonical, invalid_start] {
            assert!(matches!(
                Completion::from_record(&input),
                Err(Error::Observation("records_unverified"))
            ));
        }
    }

    #[test]
    fn freshness_covers_the_entire_read_and_expires_at_the_deadline() {
        use std::cell::Cell;

        for (finished, fresh) in [
            (100, true),
            (114, true),
            (115, false),
            (116, false),
            (99, false),
        ] {
            let clock = Cell::new(100);
            let reads = Cell::new(0);
            let result = observe_fresh(
                || {
                    reads.set(reads.get() + 1);
                    Ok(clock.get())
                },
                || {
                    assert_eq!(reads.get(), 1);
                    // Time spent in the original observations counts against one window.
                    clock.set(finished);
                    Ok(())
                },
            );
            assert_eq!(reads.get(), 2);
            if fresh {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::Observation("init_unverified"))));
            }
        }
    }

    #[test]
    fn freshness_rejects_invalid_clocks_and_deadline_overflow() {
        for samples in [
            [Err(Error::Approval), Ok(100)],
            [Ok(100), Err(Error::Approval)],
            [Ok(u64::MAX - 14), Ok(u64::MAX)],
        ] {
            let mut clock = samples.into_iter();
            let result = observe_fresh(|| clock.next().unwrap(), || Ok(()));
            assert!(matches!(result, Err(Error::Observation("init_unverified"))));
        }
    }

    #[test]
    fn observation_errors_keep_precedence_over_clock_errors() {
        use std::cell::Cell;

        for (error, expected) in [
            (Error::Pending, "busy"),
            (Error::Approval, "records_unverified"),
            (GUARD, "guard_unverified"),
            (INIT, "init_unverified"),
        ] {
            let reads = Cell::new(0);
            let result = observe_fresh(
                || {
                    reads.set(reads.get() + 1);
                    Err(Error::Approval)
                },
                || Err(error),
            );
            assert!(matches!(result, Err(Error::Observation(code)) if code == expected));
            assert_eq!(reads.get(), 1);
        }
    }

    #[test]
    fn inconsistent_observations_leave_only_a_pending_result() {
        use crate::linux::restore::podman::launch::check_deadline;
        use crate::linux::restore::tests::TestDirectory;
        use std::cell::RefCell;

        let expected = [
            "inspect", "binding", "init", "guard", "inspect", "binding", "init", "guard",
            "records", "deadline",
        ];
        let started_at = "2026-01-01T00:00:00Z";
        let sample = json!({"State":{"StartedAt":started_at}});
        for fail_at in 0..=expected.len() {
            let root = TestDirectory::new();
            let directory = root.protected();
            directory
                .publish("test.attempt", b"original", || Ok(()))
                .unwrap();
            let calls = RefCell::new(Vec::new());
            let step = |kind| {
                let mut calls = calls.borrow_mut();
                calls.push(kind);
                if fail_at == calls.len() {
                    return Err(Error::Approval);
                }
                Ok(())
            };
            let name = "test.podman-result";
            let evidence = encode(&completed()).unwrap();
            let result = directory.publish(name, &evidence, || {
                stable(
                    || {
                        step("inspect")?;
                        let record = checked_binding(
                            started_at,
                            (sample.clone(), sample.clone()),
                            |observed| {
                                assert_eq!(observed, started_at);
                                step("binding")
                            },
                        )?;
                        step("init")?;
                        Ok(record)
                    },
                    || step("guard").map(|_| 91),
                    91,
                    || step("records"),
                )?;
                let deadline = 9;
                let now = if fail_at == expected.len() {
                    deadline
                } else {
                    deadline - 1
                };
                calls.borrow_mut().push("deadline");
                check_deadline(now, deadline)
            });
            assert_eq!(
                std::fs::read(root.0.join("test.attempt")).unwrap(),
                b"original"
            );
            assert_eq!(result.is_ok(), fail_at == 0);
            assert_eq!(directory.absent(name).unwrap(), fail_at != 0);
            assert_eq!(
                directory.absent(".test.podman-result.pending").unwrap(),
                fail_at == 0
            );
            let completed = if fail_at == 0 {
                expected.len()
            } else {
                fail_at
            };
            assert_eq!(calls.borrow().as_slice(), &expected[..completed]);
            if fail_at == expected.len() {
                assert!(matches!(result, Err(Error::Pending)));
            }
        }
    }

    #[test]
    fn recorded_program_must_match_both_guard_samples_before_records() {
        use std::cell::{Cell, RefCell};

        let evidence = Completion::from_record(&encode(&completed()).unwrap()).unwrap();
        let original = evidence.program;
        let different = [92; 32];
        let allowed = ["init", "guard", "init", "guard", "records"];
        for (programs, accepted, steps) in [
            ([original, original], true, &allowed[..]),
            ([different, different], false, &allowed[..2]),
            ([original, different], false, &allowed[..4]),
        ] {
            let calls = RefCell::new(Vec::new());
            let sample = Cell::new(0);
            let result = stable(
                || {
                    calls.borrow_mut().push("init");
                    Ok(Value::Null)
                },
                || {
                    calls.borrow_mut().push("guard");
                    let index = sample.get();
                    sample.set(index + 1);
                    Ok(programs[index])
                },
                evidence.program,
                || {
                    calls.borrow_mut().push("records");
                    Ok(())
                },
            );
            if accepted {
                assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Observation("guard_unverified"))
                ));
            }
            assert_eq!(calls.borrow().as_slice(), steps);
        }
    }

    #[test]
    fn exact_image_and_single_network_only() {
        let plan = fixture(Engine::Podman);
        let mut record =
            json!({"Image":plan.image_id,"NetworkSettings":{"Networks":{&plan.network:{}}}});
        assert!(matches_image_network(&plan, &record));
        record["Image"] = json!(format!("sha256:{}", plan.image_id));
        assert!(matches_image_network(&plan, &record));
        record["NetworkSettings"]["Networks"]["other"] = json!({});
        assert!(!matches_image_network(&plan, &record));
        record["NetworkSettings"]["Networks"] = json!({"different":{}});
        assert!(!matches_image_network(&plan, &record));
        record["NetworkSettings"]["Networks"] = json!({&plan.network:{}});
        record["Image"] = json!("d".repeat(64));
        assert!(!matches_image_network(&plan, &record));
    }

    #[test]
    fn both_current_views_must_match_the_recorded_start_time() {
        let read = |stamp| json!({"State":{"StartedAt":stamp}});
        let zero = read("0001-01-01T00:00:00Z");
        let first = read("2026-01-01T00:00:00Z");
        let later = read("2026-01-01T00:00:01Z");
        assert!(agreed_start(&zero, &zero).is_err());
        assert!(agreed_start(&Value::Null, &first).is_err());
        assert!(agreed_start(&first, &later).is_err());
        let original = agreed_start(&first, &first).unwrap();
        let mut evidence = completed();
        evidence.started_at = original.to_owned();
        let recorded = Completion::from_record(&encode(&evidence).unwrap()).unwrap();
        let verify = || {
            checked_binding(
                &recorded.started_at,
                (first.clone(), first.clone()),
                |observed| {
                    assert_eq!(observed, original);
                    Ok(())
                },
            )
        };
        assert_eq!(verify().unwrap(), first);
        assert!(matches!(
            checked_binding(&recorded.started_at, (later.clone(), later), |_| {
                panic!("a changed start stamp must not reach the inventory verifier")
            }),
            Err(Error::Observation("init_unverified"))
        ));
        assert_eq!(verify().unwrap(), first);
    }
}
