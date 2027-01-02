mod bundle;
mod engine;
mod image_policy;
mod placement;
mod restore;
mod runtime;
mod store;

use std::os::unix::process::CommandExt;

use palladium_firewall::contract::v2::{Rule, Target};
use palladium_firewall::image_repository::ImageRepository;
use palladium_firewall_guard::{Binding, Guard};
use serde::{Deserialize, Serialize};

use crate::linux::runtime::Operation;
use crate::linux::store::Assignment;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0} Running init protection unverified. Keep starts inhibited.")]
    Observation(&'static str),
    #[error("Unsupported rootful runtime operation.")]
    Operation,
    #[error("Use supervised-start <request-id> <initial|predecessor-token> <full-id>.")]
    StartRequest,
    #[error("The host assignment or one-use start approval is missing or stale.")]
    Approval,
    #[error("The local engine or stopped container does not match the assignment.")]
    Engine,
    #[error("The experimental restore intent is missing, unsupported or stale.")]
    Restore,
    #[error("The workload requires an unsupported launch or socket configuration.")]
    Isolation,
    #[error("Published ports are unsupported. Omit --publish and --publish-all.")]
    PublishedPorts,
    #[error("The initial process is outside its approved placement.")]
    Placement,
    #[error(
        "Unresolved supervised start. Inhibit starts, stop the managed workload and reconcile its guard and records."
    )]
    Pending,
    #[error(
        "Podman lifetime unverified. Keep starts inhibited and reconcile the workload and guard."
    )]
    Lifetime,
    #[error(
        "Podman owner-loss stop unverified. Keep starts inhibited and reconcile the workload and guard."
    )]
    OwnerStop,
    #[error("The local runtime operation failed.")]
    Runtime,
    #[error("The assignment does not match a confirmed image policy. Keep starts inhibited.")]
    ImagePolicy,
    #[error("Palladium cannot verify the image repository for this Podman start.")]
    ImageProvenance,
    #[error("A required local resource is unavailable.")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Guard(#[from] palladium_firewall_guard::Error),
    #[error(transparent)]
    Oci(#[from] palladium_firewall_oci::Error),
}

#[derive(Clone, Copy, Deserialize, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Engine {
    Docker,
    Podman,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GuardProfile {
    #[default]
    Direct,
    Redundant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    engine: Engine,
    instance: Option<String>,
    target: Target,
    container_id: String,
    image_id: String,
    image_repository: Option<ImageRepository>,
    network: String,
    nonce: [u8; 16],
    generation: u64,
    #[serde(default)]
    guard_profile: GuardProfile,
    rule: Rule,
}

fn full_id(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Plan {
    fn guard(&self) -> Result<Guard, Error> {
        let binding = Binding {
            engine: match self.engine {
                Engine::Docker => palladium_firewall_guard::Engine::Docker,
                Engine::Podman => palladium_firewall_guard::Engine::Podman,
            },
            owner_uid: 0,
            target: self.target.clone(),
            container_id: self.container_id.clone(),
            nonce: self.nonce,
            generation: self.generation,
        };
        Ok(match self.guard_profile {
            GuardProfile::Direct => Guard::new(binding, &self.rule)?,
            GuardProfile::Redundant
                if self.engine == Engine::Podman && self.image_repository.is_some() =>
            {
                Guard::new_redundant(binding, &self.rule)?
            }
            GuardProfile::Redundant => return Err(Error::ImagePolicy),
        })
    }

    fn slice(&self) -> String {
        Guard::slice(self.nonce)
    }
}

pub(crate) fn run(args: Vec<String>) -> Result<(), Error> {
    if !rustix::process::getuid().is_root() || !rustix::process::geteuid().is_root() {
        return Err(Error::Approval);
    }
    if args == ["features"] {
        return Err(Engine::Docker.runtime().arg("features").exec().into());
    }
    let id = args
        .last()
        .filter(|id| full_id(id))
        .ok_or(Error::Operation)?;
    if let Some(result) = restore_command(&args, id) {
        return result;
    }
    run_oci(&args, id)
}

fn run_oci(args: &[String], id: &str) -> Result<(), Error> {
    let assignment = Assignment::open(id)?;
    let plan = &assignment.plan;
    if restore::podman::labelled(args) {
        return restore::podman::callback(&assignment, args);
    }
    let guard = plan.guard()?;
    let operation = plan.operation(args)?;
    if plan.image_repository.is_some()
        && (operation == Operation::Arm
            || plan.engine == Engine::Podman
                && matches!(
                    operation,
                    Operation::Create | Operation::Start | Operation::SupervisedStart
                ))
    {
        return Err(Error::ImagePolicy);
    }
    if matches!(
        operation,
        Operation::Install | Operation::Arm | Operation::Cancel
    ) {
        assignment.require_no_attempt()?;
    }
    if plan.engine == Engine::Podman
        && matches!(
            operation,
            Operation::Install | Operation::Arm | Operation::Create | Operation::Start
        )
    {
        assignment.authorize(None)?;
    }
    match operation {
        Operation::Install => {
            plan.inspect()?;
            guard.install()?;
        }
        Operation::SealRestore => assignment.seal_restore(&guard)?,
        Operation::EnrollRestore => assignment.enroll_restore()?,
        Operation::RestoreGuard => assignment.restore_guard(&guard)?,
        Operation::SupervisedStart => return Err(Error::StartRequest),
        Operation::Arm => {
            let socket = plan.inspect()?;
            let _reservation = guard.admit()?;
            assignment.arm(socket, None)?;
        }
        Operation::Cancel => {
            let _reservation = guard.admit()?;
            assignment.cancel()?;
        }
        Operation::Retire => assignment.retire_guard(&guard)?,
        Operation::Create => {
            if let Err(error) = assignment.create(&guard, args) {
                if plan.engine == Engine::Docker {
                    plan.report(&error);
                }
                return Err(error);
            }
        }
        Operation::Start => assignment.start(&guard, args)?,
        Operation::Cleanup => return Err(plan.engine.runtime().args(args).exec().into()),
    }
    Ok(())
}

fn restore_command(args: &[String], id: &str) -> Option<Result<(), Error>> {
    let result = match args {
        [verb, request, after, _] if verb == "supervised-start" => (|| {
            let request = restore::completion::Request::new(request, after)?;
            Assignment::open(id)?.supervised_start(request)
        })(),
        [verb, boot, predecessor, _] if verb == "podman-authorize-restart" => {
            restore::podman::authorize(id, boot, predecessor)
        }
        [verb, boot, predecessor, _] if verb == "podman-seal-stopped" => {
            restore::podman::seal_stopped(id, boot, predecessor)
        }
        [verb, boot, _] => match verb.as_str() {
            "podman-supervised-start" => restore::podman::start(id, boot),
            "podman-managed-start" => restore::podman::start_managed(id, boot),
            restore::podman::OWNER_START => restore::podman::start_with_stop(id, boot),
            restore::podman::OWNER_STOP => restore::podman::stop_post(id, boot),
            "podman-recover-guard" => restore::podman::recover(id, boot),
            "podman-reconcile-stopped" => restore::podman::reconcile(id, boot),
            "podman-install-guard" => restore::podman::install(id, boot),
            "podman-enroll" => restore::podman::enroll_acquisition(id, boot),
            "docker-recover-guard" => restore::recovery::install(id, boot),
            _ => return None,
        },
        [verb, _] => match verb.as_str() {
            "supervised-start" => Err(Error::StartRequest),
            "podman-observe-init" => restore::podman::report(id),
            "attempt-status" => restore::status::report(id),
            "stage-restore" => restore::stage(id),
            "seal-docker-26-restore" => {
                Assignment::open(id).and_then(|assignment| assignment.seal_docker_26_restore())
            }
            "podman-snapshot" => restore::podman::snapshot(id),
            "podman-preflight" => restore::podman::preflight(id),
            #[cfg(debug_assertions)]
            "podman-verify-stopped-acquisition" => restore::podman::verify_acquisition(id),
            #[cfg(debug_assertions)]
            "podman-publish-stopped-acquisition" => restore::podman::publish_acquisition(id),
            _ => return None,
        },
        _ => return None,
    };
    Some(result)
}

impl Assignment {
    fn create(&self, guard: &Guard, args: &[String]) -> Result<(), Error> {
        let plan = &self.plan;
        let mut ticket = self.consume("armed")?;
        let (bundle, config) = plan.config()?;
        plan.isolate(&bundle)?;
        let admission = guard.admit()?;
        plan.verify_docker_image_rule(ticket.lease.is_some())?;
        ticket.check(self)?;
        if !plan.engine.runtime().args(args).status()?.success() {
            return Err(Error::Runtime);
        }
        drop(admission);
        ticket.process = Some(plan.placement(&bundle, guard)?);
        ticket.config = Some(config);
        ticket.check(self)?;
        self.save("created", &ticket)
    }

    fn start(&self, guard: &Guard, args: &[String]) -> Result<(), Error> {
        let ticket = self.consume("created")?;
        let plan = &self.plan;
        let (bundle, hash) = plan.config()?;
        if ticket.config != Some(hash) || ticket.process != Some(plan.placement(&bundle, guard)?) {
            return Err(Error::Placement);
        }
        plan.verify_docker_image_rule(ticket.lease.is_some())?;
        ticket.check(self)?;
        if ticket.lease.is_none() {
            return Err(plan.engine.runtime().args(args).exec().into());
        }
        if !plan.engine.runtime().args(args).status()?.success() {
            return Err(Error::Runtime);
        }
        ticket.check(self)?;
        self.save("started", &ticket)
    }
}

#[cfg(test)]
fn fixture(engine: Engine) -> Plan {
    Plan {
        engine,
        instance: Some("docker-main".into()),
        target: Target {
            kind: palladium_firewall::contract::v2::WorkloadKind::Container,
            id: "a".repeat(64),
        },
        container_id: "b".repeat(64),
        image_id: "c".repeat(64),
        image_repository: None,
        network: "bridge1".to_owned(),
        nonce: [1; 16],
        generation: 1,
        guard_profile: GuardProfile::Direct,
        rule: Rule {
            mode: palladium_firewall::rules::Mode::Block,
            sites: vec![],
        },
    }
}

#[test]
fn redundant_guard_requires_a_rootful_podman_repository() {
    let repository = ImageRepository::try_from("docker.io/example/workload".to_owned()).unwrap();
    let mut plan = fixture(Engine::Podman);
    plan.guard_profile = GuardProfile::Redundant;
    assert!(matches!(plan.guard(), Err(Error::ImagePolicy)));
    plan.image_repository = Some(repository);
    assert!(plan.guard().is_ok());
    plan.engine = Engine::Docker;
    assert!(matches!(plan.guard(), Err(Error::ImagePolicy)));
}
