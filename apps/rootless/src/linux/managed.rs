//! The manual broker accepts only its original wrapper. Managed runtime
//! operations remain inhibited independently of host enrollment state.
mod barrier;
mod docker;
mod identity;
#[cfg(all(feature = "research-podman-create", debug_assertions))]
pub(super) mod podman;
mod restore;

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;

use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::managed::barrier::{Attempt, Barrier};
use crate::linux::managed::docker::Docker;
use crate::linux::managed::identity::{Evidence, Ipam};
use crate::linux::managed::restore::Prior;
use crate::linux::peer::{Identity, identity, open, trusted};
use crate::linux::store::{Plan, boot, private, read};
use crate::linux::{Engine, broker, full_id, incarnation};
use crate::linux::{Error, ROOT, WRAPPER};

pub(super) const MANAGED: &str = "/usr/lib/palladium/palladium-rootless-managed";
const PLANS: &str = "/etc/palladium/rootless-managed";
const STATE: &str = "/var/lib/palladium/rootless";

fn manual(running: Identity, installed: Identity, managed: Option<Identity>) -> Result<(), Error> {
    if running != installed || managed == Some(running) {
        return Err(Error::Approval);
    }
    Ok(())
}

pub(super) fn require_manual_wrapper() -> Result<(), Error> {
    let managed = match open(MANAGED, OFlags::PATH) {
        Ok(file) => Some(identity(&file.metadata()?)),
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    manual(
        identity(&fs::metadata("/proc/self/exe")?),
        identity(&open(WRAPPER, OFlags::PATH)?.metadata()?),
        managed,
    )
}

pub(super) fn require_manual_owner(uid: u32) -> Result<(), Error> {
    for path in [
        format!("{PLANS}/{uid}.json"),
        format!("{STATE}/{uid}.inhibited"),
        format!("{STATE}/.{uid}.inhibited.pending"),
        format!("{ROOT}/{}", Attempt::name(uid)),
    ] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(Error::Approval),
        }
    }
    Ok(())
}

const INVENTORY: &str = "/etc/palladium/firewall-inventory.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    version: u8,
    instance: String,
    image_id: String,
    network: String,
    plan: Plan,
    #[serde(
        default,
        deserialize_with = "Ipam::present",
        skip_serializing_if = "Option::is_none"
    )]
    ipam: Option<Ipam>,
}

impl Approval {
    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        // Decode the original bytes for duplicate checks. Serde also accepts
        // positional structs, so require JSON objects throughout the v2 plan.
        let approval: Self = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
        Ipam::validate(approval.version, approval.ipam.as_ref())?;
        if approval.version == 2 {
            let value: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
            require(
                value.is_object()
                    && value["ipam"].is_object()
                    && value["plan"].is_object()
                    && value["plan"]["target"].is_object()
                    && value["plan"]["rule"].is_object(),
            )?;
        }
        Ok(approval)
    }
}

fn require(condition: bool) -> Result<(), Error> {
    condition.then_some(()).ok_or(Error::Approval)
}

fn account(uid: u32, home: &str, accounts: &str) -> Result<u32, Error> {
    let mut matched = accounts
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .filter(|row| row.get(2).and_then(|id| id.parse::<u32>().ok()) == Some(uid));
    let entry = matched.next().ok_or(Error::Approval)?;
    let [name, _, _, group, _, registered, _] = entry.as_slice() else {
        return Err(Error::Approval);
    };
    require(
        !name.is_empty()
            && *registered == home
            && home == format!("/home/{name}")
            && matched.next().is_none(),
    )?;
    group
        .parse()
        .ok()
        .filter(|gid| !matches!(*gid, 0 | 65534 | u32::MAX))
        .ok_or(Error::Approval)
}

fn roots() -> Result<(), Error> {
    for dir in [
        "/etc",
        "/etc/palladium",
        "/usr",
        "/usr/bin",
        "/usr/sbin",
        "/usr/lib",
        "/usr/lib/palladium",
        "/var",
        "/var/lib",
        "/var/lib/palladium",
        "/run",
        "/home",
    ] {
        require(trusted(dir)?.is_dir())?;
    }
    let dir = trusted(PLANS)?;
    require(dir.is_dir() && dir.mode() & 0o7777 == 0o700)
}

fn executable(path: &str) -> Result<(Identity, [u8; 32]), Error> {
    let mut file = open(path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let meta = file.metadata()?;
    require(
        meta.uid() == 0
            && meta.is_file()
            && meta.nlink() == 1
            && meta.mode() & 0o7777 == 0o755
            && (1..=128 * 1024 * 1024).contains(&meta.len()),
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    let mut remaining = meta.len();
    while remaining > 0 {
        let n = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..n])?;
        hash.update(&buffer[..n]);
        remaining -= n as u64;
    }
    Ok((identity(&meta), hash.finalize().into()))
}

fn parent(plan: &Plan) -> Result<File, Error> {
    let uid = plan.owner_uid;
    let group = format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/{}",
        plan.slice()
    );
    let file = open(&group, OFlags::PATH | OFlags::DIRECTORY)?;
    require(file.metadata()?.uid() == uid)?;
    for (name, expected) in [
        ("cgroup.events", "populated 0"),
        ("cgroup.stat", "nr_descendants 0"),
    ] {
        let data = open(
            &format!("{group}/{name}"),
            OFlags::RDONLY | OFlags::NONBLOCK,
        )?;
        require(
            read(&data, 4096)?
                .split(|byte| *byte == b'\n')
                .any(|line| line == expected.as_bytes()),
        )?;
    }
    Ok(file)
}

#[derive(Serialize)]
struct Record<'a> {
    version: u8,
    inhibited: bool,
    boot_id: String,
    approval: &'a Approval,
    owner_gid: u32,
    wrapper: &'static str,
    wrapper_digest: [u8; 32],
    inventory_digest: [u8; 32],
    parent: Identity,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<Evidence>,
}

impl Record<'_> {
    fn encode(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(self).map_err(|_| Error::Approval)
    }
}

pub(super) enum Action {
    Enroll,
    Restore,
}

impl Action {
    pub(super) fn install(self, uid: u32, id: &str, instance: &str) -> Result<(), Error> {
        broker::host_root(uid)?;
        require(full_id(id))?;
        roots()?;
        require_manual_wrapper()?;
        let owner = incarnation::reserve_owner(uid)?;
        let attempt = Attempt::fresh(uid)?;
        let barrier = Barrier::open(uid)?;
        let prior = match self {
            Self::Enroll => {
                barrier.fresh()?;
                None
            }
            Self::Restore => Some(Prior::open(&barrier)?),
        };
        let path = format!("{PLANS}/{uid}.json");
        let source = private(&path)?;
        source.try_lock().map_err(|_| Error::Approval)?;
        let bytes = read(&source, 64 * 1024)?;
        let approval = Approval::parse(&bytes)?;
        let plan = &approval.plan;
        require(
            (prior.is_none() || approval.version == 2)
                && approval.instance == instance
                && full_id(&approval.image_id)
                && plan.engine == Engine::Docker
                && plan.image_policy.is_none(),
        )?;
        plan.validate(uid, id)?;
        let guard = plan.guard()?;
        let inventory = private(INVENTORY)?;
        let config = read(&inventory, 256 * 1024)?;
        let group = parent(plan)?;
        let gid = account(uid, &plan.home, &fs::read_to_string("/etc/passwd")?)?;
        let (managed, digest) = executable(MANAGED)?;
        let docker = Docker::pin(uid, &plan.home)?;
        let check = || {
            roots()?;
            incarnation::check_reserved(uid, &owner)?;
            if let Some(prior) = &prior {
                prior.check(&barrier)?;
            }
            let current = private(&path)?;
            let current_config = private(INVENTORY)?;
            require(
                identity(&source.metadata()?) == identity(&current.metadata()?)
                    && read(&current, 64 * 1024)? == bytes
                    && identity(&inventory.metadata()?) == identity(&current_config.metadata()?)
                    && read(&current_config, 256 * 1024)? == config
                    && identity(&group.metadata()?) == identity(&parent(plan)?.metadata()?)
                    && account(uid, &plan.home, &fs::read_to_string("/etc/passwd")?)? == gid,
            )?;
            plan.validate(uid, id)?;
            require_manual_wrapper()?;
            require(executable(MANAGED)? == (managed, digest) && executable(WRAPPER)?.1 == digest)?;
            docker.verify(uid, &plan.home, managed)
        };
        let observe = || {
            check()?;
            let snapshot = docker.observe(&approval, gid)?;
            check()?;
            Ok::<_, Error>(snapshot)
        };
        let snapshot = observe()?;
        if approval.version == 2 {
            require(snapshot.is_some() && observe()? == snapshot)?;
        }
        let record = Record {
            version: approval.version,
            inhibited: true,
            boot_id: boot()?,
            approval: &approval,
            owner_gid: gid,
            wrapper: MANAGED,
            wrapper_digest: digest,
            inventory_digest: Sha256::digest(&config).into(),
            parent: identity(&group.metadata()?),
            identity: snapshot
                .clone()
                .map(|value| Evidence::new(plan.generation, &bytes, value)),
        };
        let (held, bytes) = match &prior {
            Some(prior) => {
                let bytes = prior.attempt(record)?;
                let held = attempt.persist(&bytes)?;
                attempt.verify(&held, &bytes)?;
                (held, bytes)
            }
            None => {
                let bytes = record.encode()?;
                (barrier.persist(&bytes)?, bytes)
            }
        };
        let verify = || match &prior {
            Some(prior) => {
                prior.check(&barrier)?;
                attempt.verify(&held, &bytes)
            }
            None => barrier.verify(&held, &bytes),
        };
        if prior.is_some() {
            check()?;
        }
        verify()?;
        guard.install_pinned(&group)?;
        // No permit is written. Keep the guard installed even on readback failure.
        require(observe()? == snapshot)?;
        let _empty = guard.admit()?;
        require(identity(&group.metadata()?) == identity(&parent(plan)?.metadata()?))?;
        verify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_local_account_with_its_original_home_is_eligible() {
        let line = "owner:x:1000:1001::/home/owner:/bin/sh\n";
        assert_eq!(account(1000, "/home/owner", line).unwrap(), 1001);
        assert!(account(1001, "/home/owner", line).is_err());
        assert!(account(1000, "/home/other", line).is_err());
        assert!(account(1000, "/home/owner", &line.repeat(2)).is_err());
        assert!(account(1000, "/home/owner", &line.replace(":1001:", ":0:")).is_err());
    }

    #[test]
    fn only_the_distinct_manual_executable_can_request_admission() {
        let installed = [3, 5];
        let managed = [3, 6];
        assert!(manual(installed, installed, None).is_ok());
        assert!(manual(installed, installed, Some(managed)).is_ok());
        assert!(manual(managed, installed, None).is_err());
        assert!(manual(managed, installed, Some(managed)).is_err());
        assert!(manual(managed, managed, Some(managed)).is_err());
    }
}
