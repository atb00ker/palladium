use std::fs;

use palladium_firewall_guard::Guard;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::linux::restore::podman::launch::proof::{Client, decode, encode};
use crate::linux::restore::podman::origin::{
    self, CONMON, Identity, Mode, Origin, PODMAN, Process,
};
use crate::linux::runtime::{self, Operation};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Engine, Error, GuardProfile, Plan, full_id};

const PREFIX: &str = "--palladium-request=";
const PHASES: [&str; 5] = ["client", "create", "created", "start", "started"];

pub(crate) fn labelled(args: &[String]) -> bool {
    args.iter().any(|arg| arg.starts_with(PREFIX))
}

fn parse<'a>(plan: &Plan, args: &'a [String]) -> Result<(Operation, &'a str, Vec<String>), Error> {
    let index = usize::from(args.first().is_some_and(|arg| arg == "--systemd-cgroup"));
    let label = args
        .get(index)
        .and_then(|arg| arg.strip_prefix(PREFIX))
        .filter(|s| full_id(s))
        .ok_or(Error::Operation)?;
    let mut clean = args.to_vec();
    clean.remove(index);
    let operation = plan.operation(&clean)?;
    let supported = match operation {
        Operation::Create => index == 1,
        Operation::Start => index == 0,
        Operation::Cleanup => index == 0 && clean == ["delete", "--force", &plan.container_id],
        _ => false,
    };
    if plan.engine != Engine::Podman || !supported {
        return Err(Error::Operation);
    }
    Ok((operation, label, clean))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub(super) client: Client,
    pub(super) config: [u8; 32],
    pub(super) process: [u64; 3],
    network: Identity,
    pub(super) monitor: Process,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid_namespace: Option<Identity>,
}

impl Receipt {
    fn created(
        client: Client,
        plan: &Plan,
        guard: &Guard,
        monitor: Process,
        mode: Option<Mode>,
    ) -> Result<Self, Error> {
        let (bundle, config) = plan.config()?;
        plan.isolate(&bundle)?;
        let process = plan.placement(&bundle, guard)?;
        let network = origin::identity(&format!("/proc/{}/ns/net", process[0]))?;
        Ok(Self {
            client,
            config,
            process,
            network,
            monitor,
            pid_namespace: mode
                .map(|Mode::StopOnOwnerDeath| private_pid_namespace(process[0]))
                .transpose()?,
        })
    }

    pub(super) fn check_placement(&self, plan: &Plan) -> Result<(), Error> {
        let [pid, proc_inode, scope_inode] = self.process;
        let id = &plan.container_id;
        let group = format!("/{}/libpod-{id}.scope/container", plan.slice());
        if origin::identity(&format!("/proc/{pid}/ns/net"))? != self.network
            || fs::read_to_string(format!("/proc/{pid}/cgroup"))? != format!("0::{group}\n")
            || origin::identity(&format!("/sys/fs/cgroup{group}"))?.1 != scope_inode
            || origin::identity(&format!("/proc/{pid}"))?.1 != proc_inode
        {
            return Err(Error::Placement);
        }
        Ok(())
    }

    pub(super) fn check_private_pid_namespace(&self) -> Result<(), Error> {
        if self.pid_namespace != Some(private_pid_namespace(self.process[0])?) {
            return Err(Error::Placement);
        }
        Ok(())
    }

    pub(super) fn require_mode(&self, mode: Option<Mode>) -> Result<(), Error> {
        if self.pid_namespace.is_some() != mode.is_some() {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(super) fn running(&self, plan: &Plan, container: &Value) -> Result<(), Error> {
        self.running_metadata(plan, container)?;
        self.check_placement(plan)?;
        if self.pid_namespace.is_some() {
            self.check_private_pid_namespace()?;
        }
        Ok(())
    }

    pub(super) fn running_metadata(&self, plan: &Plan, container: &Value) -> Result<(), Error> {
        let pid = self.process[0];
        let id = &plan.container_id;
        let state = &container["State"];
        if container["Id"] != *id
            || container["OCIRuntime"] != runtime::ADAPTER_RUNTIME
            || container["HostConfig"]["CgroupParent"] != plan.slice()
            || state["Pid"] != pid
            || state["Running"] != true
            || state["Status"] != "running"
            || ["Paused", "Dead", "Restarting"]
                .iter()
                .any(|field| state[*field] != false)
        {
            return Err(Error::Placement);
        }
        Ok(())
    }
}

fn private_pid_namespace(pid: u64) -> Result<Identity, Error> {
    let namespace = origin::identity(&format!("/proc/{pid}/ns/pid"))?;
    if namespace == origin::identity("/proc/1/ns/pid")? {
        return Err(Error::Placement);
    }
    Ok(namespace)
}

// Append-only, exclusive claims precede runtime calls. Failed phases never
// return to the preceding state. A cleanup claim closes all future phases.
pub(super) struct Journal<'a> {
    directory: &'a RestoreDirectory,
    id: &'a str,
    label: Option<&'a str>,
}

impl<'a> Journal<'a> {
    pub(super) fn new(directory: &'a RestoreDirectory, id: &'a str) -> Self {
        Self {
            directory,
            id,
            label: None,
        }
    }

    pub(super) fn for_attempt(
        directory: &'a RestoreDirectory,
        plan: &'a Plan,
        label: &'a str,
    ) -> Self {
        let label = matches!(plan.guard_profile, GuardProfile::Redundant).then_some(label);
        Self {
            directory,
            id: &plan.container_id,
            label,
        }
    }

    fn name(&self, phase: &str) -> String {
        match self.label {
            Some(label) => format!("{}.podman-{label}-{phase}", self.id),
            None => format!("{}.podman-{phase}", self.id),
        }
    }
    pub(super) fn require(&self, count: usize) -> Result<(), Error> {
        for (index, phase) in PHASES.into_iter().chain(["delete"]).enumerate() {
            let name = self.name(phase);
            if !self.directory.absent(&format!(".{name}.pending"))?
                || self.directory.absent(&name)? != (index >= count)
            {
                return Err(Error::Approval);
            }
        }
        Ok(())
    }
    fn read<T: for<'de> Deserialize<'de> + Serialize>(&self, phase: &str) -> Result<T, Error> {
        let file = self.directory.private(&self.name(phase), OFlags::RDONLY)?;
        decode(&store::read(&file, 4096)?)
    }
    fn write(&self, phase: &str, data: &impl Serialize) -> Result<(), Error> {
        self.directory
            .publish(&self.name(phase), &encode(data)?, || Ok(()))
    }
    pub(super) fn register(&self, client: Client) -> Result<(), Error> {
        self.require(0)?;
        self.write("client", &client)
    }
    fn created(&self, client: Client) -> Result<Receipt, Error> {
        let receipt: Receipt = self.read("created")?;
        if self.read::<Client>("client")? != client
            || self.read::<Client>("create")? != client
            || receipt.client != client
        {
            return Err(Error::Approval);
        }
        Ok(receipt)
    }
    pub(super) fn outcome(&self, client: Client) -> Result<Receipt, Error> {
        self.require(5)?;
        for phase in ["armed", "created", "started"] {
            if !self
                .directory
                .absent(&format!(".{}.{phase}.pending", self.id))?
            {
                return Err(Error::Approval);
            }
        }
        let created = self.created(client)?;
        if self.read::<Receipt>("start")? != created || self.read::<Receipt>("started")? != created
        {
            return Err(Error::Approval);
        }
        Ok(created)
    }
}

fn invoke(args: &[String]) -> Result<(), Error> {
    if !Engine::Podman.runtime().args(args).status()?.success() {
        return Err(Error::Runtime);
    }
    Ok(())
}

pub(crate) fn callback(staged: &Assignment, args: &[String]) -> Result<(), Error> {
    let plan = &staged.plan;
    let id = &plan.container_id;
    let (operation, label, clean) = parse(plan, args)?;
    let directory = RestoreDirectory::open(store::ROOT)?;
    let journal = Journal::for_attempt(&directory, plan, label);
    let client: Client = journal.read("client")?;
    let attempt = client.check(staged, label)?;
    let origin = Origin::pin(&attempt.controller, client.child)?;
    let monitor = match operation {
        Operation::Create => Some(origin.parent),
        Operation::Start => Some(journal.created(client)?.monitor),
        _ => None,
    };
    let check = || {
        attempt.verify(staged)?;
        if journal.read::<Client>("client")? != client {
            return Err(Error::Approval);
        }
        origin.verify(
            id,
            attempt.controller.owner,
            client.child,
            if operation == Operation::Create {
                CONMON
            } else {
                PODMAN
            },
            monitor,
        )
    };
    check()?;
    let guard = plan.guard()?;
    match operation {
        Operation::Create => {
            journal.require(1)?;
            let (bundle, config) = plan.config()?;
            plan.isolate(&bundle)?;
            let admission = guard.admit()?;
            journal.write("create", &client)?;
            attempt.verify_image_rule(plan)?;
            check()?;
            invoke(&clean)?;
            drop(admission);
            let receipt = Receipt::created(client, plan, &guard, origin.parent, attempt.mode)?;
            if receipt.config != config {
                return Err(Error::Isolation);
            }
            check()?;
            journal.require(2)?;
            journal.write("created", &receipt)
        }
        Operation::Start => {
            journal.require(3)?;
            let created = journal.created(client)?;
            journal.write("start", &created)?;
            if Some(created.monitor) != monitor
                || Receipt::created(client, plan, &guard, created.monitor, attempt.mode)? != created
            {
                return Err(Error::Placement);
            }
            attempt.verify_image_rule(plan)?;
            check()?;
            invoke(&clean)?;
            guard.verify()?;
            check()?;
            journal.require(4)?;
            journal.write("started", &created)
        }
        Operation::Cleanup => {
            if !directory.absent(&journal.name("started"))? {
                return Err(Error::Approval);
            }
            journal.write("delete", &client)?;
            check()?;
            invoke(&clean)
        }
        _ => Err(Error::Operation),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::linux::fixture;
    use crate::linux::restore::tests::TestDirectory;

    #[test]
    fn only_observed_shapes_remove_one_correlation_label() {
        let plan = fixture(Engine::Podman);
        let id = &plan.container_id;
        let label = "d".repeat(64);
        let flag = format!("{PREFIX}{label}");
        let mut create = vec![
            "--systemd-cgroup".into(),
            flag.clone(),
            "create".into(),
            "--bundle".into(),
            plan.bundle(),
            "--pid-file".into(),
            format!("/run/containers/storage/overlay-containers/{id}/userdata/pidfile"),
            id.clone(),
        ];
        let (operation, tag, clean) = parse(&plan, &create).unwrap();
        assert_eq!(operation, Operation::Create);
        assert_eq!(tag, label);
        assert!(!labelled(&clean));
        create.swap(0, 1);
        assert!(parse(&plan, &create).is_err());
        let start = [flag.clone(), "start".to_owned(), id.clone()];
        assert_eq!(parse(&plan, &start).unwrap().0, Operation::Start);
        assert!(parse(&fixture(Engine::Docker), &start).is_err());
        let words = |args: &[&str]| args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse(&plan, &words(&[&flag, "delete", "--force", id]))
                .unwrap()
                .0,
            Operation::Cleanup
        );
        for invalid in [
            vec![&flag as &str, &flag, "start", id],
            vec!["start", &flag, id],
            vec![&flag, "start", "wrong"],
            vec!["--palladium-request=short", "start", id],
            vec![&flag, "state", id],
            vec![&flag, "arm", id],
            vec![&flag, "delete", id],
            vec!["start", id],
        ] {
            assert!(parse(&plan, &words(&invalid)).is_err());
        }
    }

    fn client(pid: u32) -> Client {
        serde_json::from_value(
            json!({"digest":vec![1;32],"marker":[3,4],"child":{"pid":pid,"directory":[1,2]}}),
        )
        .unwrap()
    }

    #[test]
    fn requires_both_one_use_claims_and_receipts_for_exact_child() {
        let root = TestDirectory::new();
        let directory = root.protected();
        let journal = Journal::new(&directory, "test");
        let current = client(42);
        let receipt = Receipt {
            client: current,
            config: [7; 32],
            process: [33, 44, 55],
            network: (4, 5),
            monitor: client(44).child,
            pid_namespace: None,
        };
        journal.register(current).unwrap();
        assert!(journal.register(current).is_err());
        journal.require(1).unwrap();
        journal.write("create", &current).unwrap();
        assert!(journal.write("create", &current).is_err());
        assert!(journal.require(1).is_err());
        assert!(journal.require(3).is_err());
        journal.write("created", &receipt).unwrap();
        journal.require(3).unwrap();
        assert!(journal.created(client(43)).is_err());
        journal.write("start", &receipt).unwrap();
        assert!(journal.write("start", &receipt).is_err());
        assert!(journal.outcome(current).is_err());
        journal.write("started", &receipt).unwrap();
        assert_eq!(journal.outcome(current).unwrap(), receipt);
        for phase in ["armed", "created", "started"] {
            let name = format!(".test.{phase}.pending");
            directory.publish(&name, b"", || Ok(())).unwrap();
            assert!(journal.outcome(current).is_err());
            directory.remove(&name).unwrap();
        }
        assert!(journal.outcome(client(43)).is_err());
        directory.remove(&journal.name("started")).unwrap();
        journal
            .write(
                "started",
                &Receipt {
                    process: [33, 45, 55],
                    ..receipt
                },
            )
            .unwrap();
        assert!(journal.outcome(current).is_err());
    }

    #[test]
    fn redundant_attempts_keep_distinct_phase_records() {
        let root = TestDirectory::new();
        let directory = root.protected();
        let mut plan = fixture(Engine::Podman);
        plan.guard_profile = GuardProfile::Redundant;
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let original = Journal::for_attempt(&directory, &plan, &first);
        let successor = Journal::for_attempt(&directory, &plan, &second);
        let legacy = Journal::new(&directory, &plan.container_id);
        original.write("client", &7_u8).unwrap();
        successor.require(0).unwrap();
        legacy.require(0).unwrap();
        assert!(original.require(0).is_err());
        successor.write("client", &9_u8).unwrap();
        assert_eq!(original.read::<u8>("client").unwrap(), 7);
        assert_eq!(successor.read::<u8>("client").unwrap(), 9);
    }

    #[test]
    fn interrupted_publication_and_cleanup_close_admission() {
        let root = TestDirectory::new();
        let directory = root.protected();
        let journal = Journal::new(&directory, "test");
        journal.register(client(42)).unwrap();
        let pending = format!(".{}.pending", journal.name("create"));
        directory.publish(&pending, b"", || Ok(())).unwrap();
        assert!(journal.require(1).is_err());
        directory.remove(&pending).unwrap();
        journal.write("delete", &client(42)).unwrap();
        assert!(journal.require(1).is_err());
        assert!(journal.write("delete", &client(42)).is_err());
    }
}
