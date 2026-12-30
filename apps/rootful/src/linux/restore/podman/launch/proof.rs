//! A boot-local client record identifies the one direct child. Neither the
//! record nor the visible CLI label suffices without the live controller.
use std::fs::{File, TryLockError};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::restore::podman::origin::{self, CONMON, Controller, Identity, PODMAN, Process};
use crate::linux::restore::podman::{ANCHOR, MAX_BASELINE, anchors};
use crate::linux::restore::record::boot_id;
use crate::linux::restore::{IntentStore, lease, require_no_tickets};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Engine, Error, full_id, runtime};

pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::Approval)
}

pub(super) fn decode<T: for<'a> Deserialize<'a> + Serialize>(bytes: &[u8]) -> Result<T, Error> {
    let value = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
    if encode(&value)? != bytes {
        return Err(Error::Approval);
    }
    Ok(value)
}

fn random() -> Result<[u8; 32], Error> {
    let mut nonce = [0; 32];
    store::open("/dev/urandom", OFlags::RDONLY)?.read_exact(&mut nonce)?;
    if nonce == [0; 32] {
        return Err(Error::Approval);
    }
    Ok(nonce)
}

fn digest_file(digest: &mut Sha256, file: &File, max: u64) -> Result<[u8; 32], Error> {
    let hash = Sha256::digest(store::read(file, max)?);
    digest.update(encode(&store::identity(file)?)?);
    digest.update(hash);
    Ok(hash.into())
}

// Never inspect through the Podman API during an OCI callback. The engine is
// waiting on us and may hold its container lock.
pub(super) fn binding(staged: &Assignment) -> Result<[u8; 32], Error> {
    let plan = &staged.plan;
    let id = &plan.container_id;
    if plan.engine != Engine::Podman {
        return Err(Error::Approval);
    }
    plan.instance()?;
    staged.recheck()?;
    let persistent = IntentStore::directory()?;
    let transient = RestoreDirectory::open(store::ROOT)?;
    require_no_tickets(&transient, id)?;
    let mut digest = Sha256::new();
    for (directory, suffix, max) in [
        (&persistent, "assignment", store::MAX_ASSIGNMENT),
        (&persistent, "podman", MAX_BASELINE),
        (&persistent, "lock", 0),
        (&transient, "json", store::MAX_ASSIGNMENT),
    ] {
        if !directory.absent(&format!(".{id}.{suffix}.pending"))? {
            return Err(Error::Approval);
        }
        let file = directory.private(&format!("{id}.{suffix}"), OFlags::RDONLY)?;
        let hash = digest_file(&mut digest, &file, max)?;
        if matches!(suffix, "assignment" | "json") && hash != staged.digest() {
            return Err(Error::Approval);
        }
    }
    let anchor = anchors()?.private(ANCHOR, OFlags::RDONLY)?;
    digest_file(&mut digest, &anchor, 32)?;
    let inventory = store::open(
        "/etc/palladium/firewall-inventory.json",
        OFlags::RDONLY | OFlags::NONBLOCK,
    )?;
    let meta = inventory.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 || !meta.is_file() || meta.nlink() != 1 {
        return Err(Error::Approval);
    }
    digest_file(&mut digest, &inventory, 256 * 1024)?;
    for path in [
        PODMAN,
        CONMON,
        runtime::ADAPTER_RUNTIME,
        plan.engine.path(),
        "/usr/bin/palladium-inventory",
        "/usr/bin/systemctl",
        "/usr/bin/timeout",
    ] {
        digest.update(encode(&origin::trusted(path)?)?);
    }
    let slice = store::open(
        &format!("/sys/fs/cgroup/{}", plan.slice()),
        OFlags::PATH | OFlags::DIRECTORY,
    )?;
    digest.update(encode(&store::identity(&slice)?)?);
    digest.update(encode(&plan.engine.endpoint()?.identity())?);
    Ok(digest.finalize().into())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    version: u32,
    boot: String,
    id: String,
    instance: String,
    nonce: [u8; 32],
    pub(super) label: String,
    pub(super) controller: Controller,
    descriptor: i32,
    pub(super) deadline: u64,
    approval: [u8; 32],
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Client {
    digest: [u8; 32],
    marker: Identity,
    pub(super) child: Process,
}

impl Client {
    pub(super) fn new(file: &File, attempt: &Attempt, child: Process) -> Result<Self, Error> {
        Ok(Self {
            digest: Sha256::digest(encode(attempt)?).into(),
            marker: store::identity(file)?,
            child,
        })
    }

    pub(super) fn check(&self, staged: &Assignment, label: &str) -> Result<Attempt, Error> {
        let id = &staged.plan.container_id;
        let directory = IntentStore::directory()?;
        let file = directory.private(&lease::marker(id), OFlags::RDONLY)?;
        let bytes = store::read(&file, 4096)?;
        let attempt = self.match_request(&bytes, label, store::identity(&file)?)?;
        attempt.verify(staged)?;
        Ok(attempt)
    }

    fn match_request(&self, bytes: &[u8], label: &str, marker: Identity) -> Result<Attempt, Error> {
        let attempt: Attempt = decode(bytes)?;
        if self.digest != <[u8; 32]>::from(Sha256::digest(bytes))
            || label != attempt.label
            || marker != self.marker
        {
            return Err(Error::Approval);
        }
        Ok(attempt)
    }
}

impl Attempt {
    pub(super) fn begin(
        store: &IntentStore,
        staged: &Assignment,
        boot: &str,
        approval: [u8; 32],
        controller: Controller,
    ) -> Result<(Self, File), Error> {
        let id = &staged.plan.container_id;
        let mut label = String::new();
        for byte in random()? {
            std::fmt::Write::write_fmt(&mut label, format_args!("{byte:02x}"))
                .map_err(|_| Error::Approval)?;
        }
        let nonce = random()?;
        let instance = staged.plan.instance()?.to_owned();
        let deadline = store::seconds()?
            .checked_add(store::WINDOW_SECONDS)
            .ok_or(Error::Approval)?;
        let mut file = store.directory.private(
            &lease::marker(id),
            OFlags::CREATE | OFlags::WRONLY | OFlags::EXCL,
        )?;
        let attempt = Self {
            version: 1,
            boot: boot.to_owned(),
            id: id.clone(),
            instance,
            nonce,
            label,
            controller,
            descriptor: file.as_raw_fd(),
            deadline,
            approval,
        };
        file.try_lock().map_err(|_| Error::Pending)?;
        file.write_all(&encode(&attempt)?)
            .map_err(|_| Error::Pending)?;
        file.sync_all().map_err(|_| Error::Pending)?;
        store.directory.sync().map_err(|_| Error::Pending)?;
        Ok((attempt, file))
    }

    pub(super) fn verify(&self, staged: &Assignment) -> Result<(), Error> {
        if self.version != 1
            || !full_id(&self.label)
            || self.nonce == [0; 32]
            || self.boot != boot_id()?
            || self.id != staged.plan.container_id
            || self.instance != staged.plan.instance()?
            || self.approval != binding(staged)?
        {
            return Err(Error::Approval);
        }
        self.controller.verify(&self.id)?;
        self.check_lock(&IntentStore::directory()?)
    }

    fn check_lock(&self, directory: &RestoreDirectory) -> Result<(), Error> {
        let file = directory.private(&lease::marker(&self.id), OFlags::RDONLY)?;
        let owner = format!("/proc/{}/fd/{}", self.controller.owner.pid, self.descriptor);
        if store::read(&file, 4096)? != encode(self)?
            || origin::identity(&owner)? != store::identity(&file)?
            || !matches!(file.try_lock(), Err(TryLockError::WouldBlock))
            || store::seconds()? >= self.deadline
        {
            return Err(Error::Approval);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::linux::restore::tests::TestDirectory;

    fn current(file: &File) -> Attempt {
        let controller = serde_json::from_value(json!({"owner":{"pid":std::process::id(),"directory":[11,12]},"group":[13,14],"invocation":"a".repeat(32)})).unwrap();
        Attempt {
            version: 1,
            boot: "boot".into(),
            id: "test".into(),
            instance: "local".into(),
            nonce: [7; 32],
            label: "a".repeat(64),
            controller,
            descriptor: file.as_raw_fd(),
            deadline: store::seconds().unwrap() + 100,
            approval: [1; 32],
        }
    }

    #[test]
    fn copied_label_cannot_replace_live_owner_or_immutable_marker() {
        let root = TestDirectory::new();
        let directory = root.protected();
        let name = lease::marker("test");
        let mut file = directory
            .private(&name, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)
            .unwrap();
        let attempt = current(&file);
        let bytes = encode(&attempt).unwrap();
        file.write_all(&bytes).unwrap();
        assert!(attempt.check_lock(&directory).is_err());
        file.try_lock().unwrap();
        attempt.check_lock(&directory).unwrap();
        let client = Client::new(&file, &attempt, attempt.controller.owner).unwrap();
        client
            .match_request(&bytes, &attempt.label, client.marker)
            .unwrap();
        assert!(
            client
                .match_request(&bytes, &"b".repeat(64), client.marker)
                .is_err()
        );
        let mut changed = current(&file);
        changed.approval = [2; 32];
        assert!(
            client
                .match_request(&encode(&changed).unwrap(), &attempt.label, client.marker)
                .is_err()
        );
        directory.remove(&name).unwrap();
        directory.publish(&name, &bytes, || Ok(())).unwrap();
        let replacement = directory.private(&name, OFlags::RDONLY).unwrap();
        replacement.try_lock().unwrap();
        assert!(attempt.check_lock(&directory).is_err());
        assert!(
            client
                .match_request(
                    &bytes,
                    &attempt.label,
                    store::identity(&replacement).unwrap()
                )
                .is_err()
        );
    }

    #[test]
    fn expired_locked_marker_still_inhibits_next_attempt() {
        let root = TestDirectory::new();
        let directory = root.protected();
        let name = lease::marker("test");
        let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY;
        let mut file = directory.private(&name, flags).unwrap();
        let mut attempt = current(&file);
        attempt.deadline = 0;
        file.try_lock().unwrap();
        file.write_all(&encode(&attempt).unwrap()).unwrap();
        assert!(attempt.check_lock(&directory).is_err());
        drop(file);
        assert!(directory.private(&name, flags).is_err());
    }
}
