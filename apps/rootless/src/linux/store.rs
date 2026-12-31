use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};

use palladium_firewall::contract::v2::{Rule, Target};
use palladium_firewall_guard::{Binding, Guard};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::image_policy::ImageAssignment;
use crate::linux::incarnation::Generation;
use crate::linux::peer::{self, Identity, identity, open};
use crate::linux::{Engine, Error, ROOT, full_id, owner};

const MAX_ASSIGNMENT: u64 = 64 * 1024;
const MAX_TICKET: u64 = 8 * 1024;
const ARM_SECONDS: u64 = 120;

pub(crate) fn read(file: &File, max: u64) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(Error::Approval);
    }
    Ok(bytes)
}

pub(super) fn private(path: &str) -> Result<File, Error> {
    let file = open(path, OFlags::RDONLY | OFlags::NONBLOCK).map_err(|_| Error::Approval)?;
    let metadata = file.metadata()?;
    if metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
        || !metadata.is_file()
    {
        return Err(Error::Approval);
    }
    Ok(file)
}

fn seconds() -> Result<u64, Error> {
    fs::read_to_string("/proc/uptime")?
        .split_once('.')
        .and_then(|(whole, _)| whole.parse().ok())
        .ok_or(Error::Approval)
}

pub(super) fn boot() -> Result<String, Error> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    pub(crate) engine: Engine,
    pub(crate) owner_uid: u32,
    pub(crate) home: String,
    pub(crate) target: Target,
    pub(crate) container_id: String,
    pub(crate) nonce: [u8; 16],
    pub(crate) generation: u64,
    pub(crate) rule: Rule,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) image_policy: Option<ImageAssignment>,
}

impl Plan {
    pub(crate) fn guard(&self) -> Result<Guard, Error> {
        Ok(Guard::new(
            Binding {
                engine: match self.engine {
                    Engine::Docker => palladium_firewall_guard::Engine::Docker,
                    Engine::Podman => palladium_firewall_guard::Engine::Podman,
                },
                owner_uid: self.owner_uid,
                target: self.target.clone(),
                container_id: self.container_id.clone(),
                nonce: self.nonce,
                generation: self.generation,
            },
            &self.rule,
        )?)
    }

    pub(crate) fn slice(&self) -> String {
        Guard::slice(self.nonce)
    }

    pub(super) fn validate(&self, owner_uid: u32, id: &str) -> Result<(), Error> {
        let home = Path::new(&self.home);
        if self.owner_uid != owner_uid
            || self.container_id != id
            || !self.home.starts_with("/home/")
            || home
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return Err(Error::Approval);
        }
        let home = open(&self.home, OFlags::PATH | OFlags::DIRECTORY)?.metadata()?;
        if home.uid() != self.owner_uid || home.mode() & 0o022 != 0 {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(crate) fn endpoint(&self) -> Result<Option<DockerEndpoint>, Error> {
        if self.engine == Engine::Podman {
            return Ok(None);
        }
        let owner = self.owner_uid;
        let socket = open(&format!("/run/user/{owner}/docker.sock"), OFlags::PATH)?.metadata()?;
        if socket.uid() != owner || !socket.file_type().is_socket() {
            return Err(Error::Approval);
        }
        let pidfile = open(
            &format!("/run/user/{owner}/docker.pid"),
            OFlags::RDONLY | OFlags::NONBLOCK,
        )?;
        let info = pidfile.metadata()?;
        if info.uid() != owner || !info.is_file() || info.nlink() != 1 {
            return Err(Error::Approval);
        }
        let pid: u32 = std::str::from_utf8(&read(&pidfile, 32)?)
            .ok()
            .and_then(|pid| pid.trim().parse().ok())
            .filter(|pid| *pid > 1)
            .ok_or(Error::Approval)?;
        let proc = open(&format!("/proc/{pid}"), OFlags::PATH | OFlags::DIRECTORY)?;
        if proc.metadata()?.uid() != owner
            || identity(&fs::metadata(format!("/proc/{pid}/exe"))?)
                != identity(&peer::trusted("/usr/sbin/dockerd")?)
        {
            return Err(Error::Approval);
        }
        Ok(Some(DockerEndpoint {
            socket: identity(&socket),
            pid,
            process: identity(&proc.metadata()?),
        }))
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DockerEndpoint {
    socket: Identity,
    pub(crate) pid: u32,
    process: Identity,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    pub(crate) bundle: String,
    pub(crate) config: [u8; 32],
    pub(crate) process: [u64; 3],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) executable: Option<Identity>,
    pub(crate) netns: Identity,
    pub(crate) mountns: Identity,
    pub(crate) userns: Identity,
}

impl Prepared {
    pub(crate) fn verify(&self, current: &Self) -> Result<(), Error> {
        let Self {
            bundle,
            config,
            process,
            executable,
            netns,
            mountns,
            userns,
        } = self;
        for (matches, component) in [
            (bundle == &current.bundle, "OCI bundle"),
            (config == &current.config, "OCI configuration"),
            (process == &current.process, "init process"),
            (executable == &current.executable, "init executable"),
            (netns == &current.netns, "init network namespace"),
            (mountns == &current.mountns, "wrapper mount namespace"),
            (userns == &current.userns, "wrapper user namespace"),
        ] {
            if !matches {
                return Err(Error::Placement(component));
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    assignment: [u8; 32],
    boot: String,
    broker: Generation,
    deadline: u64,
    pub(crate) endpoint: Option<DockerEndpoint>,
    pub(crate) prepared: Option<Prepared>,
}

impl Ticket {
    pub(crate) fn check(&self, assignment: &Assignment, broker: Generation) -> Result<(), Error> {
        if self.broker != broker
            || self.assignment != assignment.digest
            || self.boot != boot()?
            || seconds()? >= self.deadline
            || self.endpoint != assignment.plan.endpoint()?
        {
            return Err(Error::Approval);
        }
        assignment.recheck()
    }

    fn check_obsolete(
        &self,
        assignment: &Assignment,
        broker: Generation,
        phase: &str,
    ) -> Result<(), Error> {
        if self.broker == [0; 16]
            || self.broker == broker
            || self.assignment != assignment.digest
            || self.boot != boot()?
            || self.prepared.is_some() != (phase == "created")
            || self.endpoint != assignment.plan.endpoint()?
        {
            return Err(Error::Approval);
        }
        Ok(())
    }
}

pub(crate) struct Assignment {
    path: String,
    lock: File,
    digest: [u8; 32],
    pub(crate) plan: Plan,
}

impl Assignment {
    pub(crate) fn open(uid: u32, id: &str) -> Result<Self, Error> {
        if !owner(uid) || !full_id(id) {
            return Err(Error::Approval);
        }
        let storage = Self::directory()?;
        let path = format!("{storage}/{uid}-{id}");
        let lock = private(&format!("{path}.json"))?;
        lock.try_lock().map_err(|_| Error::Approval)?;
        crate::linux::managed::require_manual_owner(uid)?;
        let bytes = read(&lock, MAX_ASSIGNMENT)?;
        let plan: Plan = serde_json::from_slice(&bytes).map_err(|_| Error::Approval)?;
        plan.validate(uid, id)?;
        Ok(Self {
            path,
            lock,
            digest: Sha256::digest(bytes).into(),
            plan,
        })
    }

    pub(crate) fn directory() -> Result<String, Error> {
        let storage = format!("{ROOT}/assignments");
        let meta = open(&storage, OFlags::PATH | OFlags::DIRECTORY)?.metadata()?;
        if meta.uid() != 0 || meta.mode() & 0o777 != 0o700 {
            return Err(Error::Approval);
        }
        Ok(storage)
    }

    pub(super) fn recheck(&self) -> Result<(), Error> {
        crate::linux::managed::require_manual_owner(self.plan.owner_uid)?;
        Self::directory()?;
        let current = private(&self.phase("json"))?;
        verify_assignment(&current, &self.lock, self.digest)
    }

    pub(crate) fn arm(
        &self,
        broker: Generation,
        endpoint: Option<DockerEndpoint>,
    ) -> Result<(), Error> {
        self.require_idle()?;
        self.save(
            "armed",
            &Ticket {
                assignment: self.digest,
                boot: boot()?,
                broker,
                deadline: seconds()?.checked_add(ARM_SECONDS).ok_or(Error::Approval)?,
                endpoint,
                prepared: None,
            },
        )
    }

    pub(crate) fn require_idle(&self) -> Result<(), Error> {
        for phase in ["armed", "created"] {
            match fs::symlink_metadata(self.phase(phase)) {
                Ok(_) => return Err(Error::Approval),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(crate) fn discard_obsolete(&self, broker: Generation) -> Result<(), Error> {
        let mut obsolete = None;
        for phase in ["armed", "created"] {
            let path = self.phase(phase);
            match fs::symlink_metadata(&path) {
                Ok(_) if obsolete.is_some() => return Err(Error::Approval),
                Ok(_) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
            let file = private(&path)?;
            let ticket: Ticket =
                serde_json::from_slice(&read(&file, MAX_TICKET)?).map_err(|_| Error::Approval)?;
            ticket.check_obsolete(self, broker, phase)?;
            obsolete = Some(path);
        }
        self.recheck()?;
        if let Some(path) = obsolete {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    pub(crate) fn disarm(&self) -> Result<(), Error> {
        for phase in ["armed", "created"] {
            match fs::remove_file(self.phase(phase)) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn phase(&self, phase: &str) -> String {
        format!("{}.{phase}", self.path)
    }

    pub(crate) fn save(&self, phase: &str, ticket: &Ticket) -> Result<(), Error> {
        let bytes = serde_json::to_vec(ticket).map_err(|_| Error::Approval)?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.phase(phase))?;
        file.write_all(&bytes)?;
        Ok(())
    }

    pub(crate) fn consume(&self, phase: &str, broker: Generation) -> Result<Ticket, Error> {
        let path = self.phase(phase);
        let file = private(&path)?;
        fs::remove_file(path)?;
        let ticket: Ticket =
            serde_json::from_slice(&read(&file, MAX_TICKET)?).map_err(|_| Error::Approval)?;
        ticket.check(self, broker)?;
        Ok(ticket)
    }
}

fn verify_assignment(current: &File, lock: &File, digest: [u8; 32]) -> Result<(), Error> {
    if identity(&current.metadata()?) != identity(&lock.metadata()?) {
        return Err(Error::Approval);
    }
    let actual: [u8; 32] = Sha256::digest(read(current, MAX_ASSIGNMENT)?).into();
    if actual != digest {
        return Err(Error::Approval);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared() -> Prepared {
        Prepared {
            bundle: "/bundle".into(),
            config: [1; 32],
            process: [1; 3],
            executable: Some([1; 2]),
            netns: [1; 2],
            mountns: [1; 2],
            userns: [1; 2],
        }
    }

    #[test]
    fn requires_same_executable() {
        for executable in [None, Some([2; 2])] {
            let current = Prepared {
                executable,
                ..prepared()
            };
            assert!(matches!(
                prepared().verify(&current),
                Err(Error::Placement("init executable"))
            ));
        }
    }

    #[test]
    fn reports_a_changed_mount_namespace_at_start() {
        let recorded = prepared();
        let mut current = prepared();
        recorded.verify(&current).unwrap();
        current.mountns = [3; 2];
        assert!(matches!(
            recorded.verify(&current),
            Err(Error::Placement("wrapper mount namespace"))
        ));
    }

    fn assignment() -> Assignment {
        Assignment {
            path: "/nonexistent-palladium-test-assignment".into(),
            lock: File::open("/dev/null").unwrap(),
            digest: [1; 32],
            plan: serde_json::from_value(serde_json::json!({
                "engine": "podman", "owner_uid": 1000, "home": "/home/fixture",
                "target": {"kind": "container", "id": "a".repeat(64)},
                "container_id": "b".repeat(64), "nonce": vec![3; 16], "generation": 1,
                "rule": {"mode": "block", "sites": []},
            }))
            .unwrap(),
        }
    }

    #[test]
    fn permits_require_the_current_broker_incarnation() {
        let ticket = Ticket {
            assignment: [1; 32],
            boot: boot().unwrap(),
            broker: [2; 16],
            deadline: seconds().unwrap() + ARM_SECONDS,
            endpoint: None,
            prepared: None,
        };
        let mut json = serde_json::to_value(ticket).unwrap();
        let updated: Ticket = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(updated.broker, [2; 16]);
        json.as_object_mut().unwrap().remove("broker");
        assert!(serde_json::from_value::<Ticket>(json).is_err());

        assert!(matches!(
            updated.check(&assignment(), [9; 16]),
            Err(Error::Approval)
        ));
    }

    #[test]
    fn recovery_accepts_only_obsolete_permits_of_the_exact_assignment() {
        let assignment = assignment();
        let current = [2; 16];
        let mut ticket = Ticket {
            assignment: assignment.digest,
            boot: boot().unwrap(),
            broker: [3; 16],
            deadline: 0,
            endpoint: None,
            prepared: None,
        };
        assert!(ticket.check_obsolete(&assignment, current, "armed").is_ok());
        assert!(ticket.check(&assignment, current).is_err());
        assert!(
            ticket
                .check_obsolete(&assignment, current, "created")
                .is_err()
        );
        ticket.prepared = Some(prepared());
        assert!(
            ticket
                .check_obsolete(&assignment, current, "created")
                .is_ok()
        );
        assert!(
            ticket
                .check_obsolete(&assignment, current, "armed")
                .is_err()
        );
        ticket.broker = [0; 16];
        assert!(
            ticket
                .check_obsolete(&assignment, current, "created")
                .is_err()
        );
        ticket.broker = current;
        assert!(
            ticket
                .check_obsolete(&assignment, current, "created")
                .is_err()
        );
        ticket.broker = [3; 16];
        ticket.assignment = [4; 32];
        assert!(
            ticket
                .check_obsolete(&assignment, current, "created")
                .is_err()
        );
        ticket.assignment = assignment.digest;
        ticket.boot = "different boot".into();
        assert!(
            ticket
                .check_obsolete(&assignment, current, "created")
                .is_err()
        );
    }

    #[test]
    fn rejects_assignment_replaced_while_a_launch_holds_the_old_lock() {
        let directory = std::env::temp_dir().join(format!(
            "palladium-assignment-recheck-{}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("assignment.json");
        let replacement = directory.join("replacement.json");
        let original = br#"{"generation":1}"#;
        let digest = Sha256::digest(original).into();
        fs::write(&path, original).unwrap();
        let locked = File::open(&path).unwrap();
        locked.try_lock().unwrap();
        verify_assignment(&File::open(&path).unwrap(), &locked, digest).unwrap();

        fs::write(&path, br#"{"generation":2}"#).unwrap();
        assert!(matches!(
            verify_assignment(&File::open(&path).unwrap(), &locked, digest),
            Err(Error::Approval)
        ));
        fs::write(&path, original).unwrap();
        verify_assignment(&File::open(&path).unwrap(), &locked, digest).unwrap();

        fs::write(&replacement, original).unwrap();
        fs::rename(&replacement, &path).unwrap();
        assert!(matches!(
            verify_assignment(&File::open(&path).unwrap(), &locked, digest),
            Err(Error::Approval)
        ));
        assert_eq!(read(&locked, MAX_ASSIGNMENT).unwrap(), original);
    }
}
