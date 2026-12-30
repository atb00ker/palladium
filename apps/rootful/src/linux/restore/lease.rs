use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::restore::{DIRECTORY, MAX_INTENT};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Engine, Error};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lease {
    nonce: [u8; 32],
    marker: (u64, u64),
    owner: u32,
    descriptor: i32,
    approval: [u8; 32],
    assignment: (u64, u64),
}

pub(super) fn marker(id: &str) -> String {
    format!("{id}.attempt")
}

fn approval(directory: &RestoreDirectory, id: &str) -> Result<[u8; 32], Error> {
    let mut digest = Sha256::new();
    for (suffix, limit) in [("json", MAX_INTENT), ("assignment", store::MAX_ASSIGNMENT)] {
        let name = format!("{id}.{suffix}");
        if !directory.absent(&format!(".{name}.pending"))? {
            return Err(Error::Approval);
        }
        let file = directory.private(&name, OFlags::RDONLY)?;
        let (device, inode) = store::identity(&file)?;
        digest.update(device.to_ne_bytes());
        digest.update(inode.to_ne_bytes());
        digest.update(Sha256::digest(store::read(&file, limit)?));
    }
    Ok(digest.finalize().into())
}

fn authorize(
    directory: &RestoreDirectory,
    id: &str,
    assignment: (u64, u64),
    lease: Option<Lease>,
) -> Result<(), Error> {
    let enrollment = format!("{id}.assignment");
    let name = marker(id);
    if !directory.absent(&format!(".{enrollment}.pending"))? {
        return Err(Error::Approval);
    }
    let Some(lease) = lease else {
        if !directory.absent(&enrollment)? || !directory.absent(&name)? {
            return Err(Error::Approval);
        }
        return Ok(());
    };

    let attempt = directory.private(&name, OFlags::RDONLY)?;
    let owner = std::fs::metadata(format!("/proc/{}/fd/{}", lease.owner, lease.descriptor))?;
    if assignment != lease.assignment
        || (owner.dev(), owner.ino()) != lease.marker
        || approval(directory, id)? != lease.approval
        || store::identity(&attempt)? != lease.marker
        || store::read(&attempt, 32)? != lease.nonce
        || !matches!(attempt.try_lock(), Err(std::fs::TryLockError::WouldBlock))
    {
        return Err(Error::Approval);
    }
    Ok(())
}

fn restore_directory() -> Result<Option<RestoreDirectory>, Error> {
    match RestoreDirectory::open(DIRECTORY) {
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

impl Assignment {
    pub(crate) fn require_no_attempt(&self) -> Result<(), Error> {
        if self.plan.engine == Engine::Docker
            && let Some(directory) = restore_directory()?
            && !directory.absent(&marker(&self.plan.container_id))?
        {
            return Err(Error::Pending);
        }
        Ok(())
    }

    pub(crate) fn authorize(&self, lease: Option<Lease>) -> Result<(), Error> {
        if self.plan.engine != Engine::Docker {
            return if lease.is_none() {
                Ok(())
            } else {
                Err(Error::Approval)
            };
        }
        let Some(directory) = restore_directory()? else {
            return if lease.is_none() {
                Ok(())
            } else {
                Err(Error::Approval)
            };
        };
        authorize(&directory, &self.plan.container_id, self.identity()?, lease)
    }
}

pub(super) struct Attempt {
    file: File,
    pub(super) lease: Lease,
}

impl Attempt {
    pub(super) fn begin(
        directory: &RestoreDirectory,
        id: &str,
        assignment: (u64, u64),
    ) -> Result<Self, Error> {
        let approval = approval(directory, id)?;
        let mut nonce = [0; 32];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let mut file =
            directory.private(&marker(id), OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?;
        file.try_lock().map_err(|_| Error::Approval)?;
        file.write_all(&nonce)?;
        file.sync_all()?;
        directory.sync()?;
        let lease = Lease {
            nonce,
            owner: std::process::id(),
            descriptor: file.as_raw_fd(),
            approval,
            marker: store::identity(&file)?,
            assignment,
        };
        Ok(Self { file, lease })
    }

    pub(super) fn finish(self, directory: &RestoreDirectory, id: &str) -> Result<(), Error> {
        let name = marker(id);
        let marker = directory.private(&name, OFlags::RDONLY)?;
        if store::identity(&marker)? != store::identity(&self.file)?
            || store::read(&marker, 32)? != self.lease.nonce
        {
            return Err(Error::Approval);
        }
        directory.remove(&name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::restore::IntentStore;
    use crate::linux::restore::tests::TestDirectory;

    #[test]
    fn only_a_live_matching_attempt_can_use_an_enrollment() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        let identity = (1, 2);
        authorize(&directory, &id, identity, None).unwrap();
        directory
            .publish(&format!("{id}.json"), b"seal", || Ok(()))
            .unwrap();
        directory
            .publish(&format!("{id}.assignment"), b"assignment", || Ok(()))
            .unwrap();
        assert!(authorize(&directory, &id, identity, None).is_err());
        let attempt = Attempt::begin(&directory, &id, identity).unwrap();
        let lease = attempt.lease;
        authorize(&directory, &id, identity, Some(lease)).unwrap();
        assert!(authorize(&directory, &id, (1, 3), Some(lease)).is_err());
        let wrong = Lease {
            nonce: [0; 32],
            ..lease
        };
        assert!(authorize(&directory, &id, identity, Some(wrong)).is_err());
        assert!(Attempt::begin(&directory, &id, identity).is_err());
        for suffix in ["json", "assignment"] {
            let mut file = directory
                .private(&format!("{id}.{suffix}"), OFlags::WRONLY)
                .unwrap();
            file.write_all(b"changed").unwrap();
            assert!(authorize(&directory, &id, identity, Some(lease)).is_err());
            drop(file);
            let mut file = directory
                .private(&format!("{id}.{suffix}"), OFlags::WRONLY | OFlags::TRUNC)
                .unwrap();
            file.write_all(if suffix == "json" {
                b"seal"
            } else {
                b"assignment"
            })
            .unwrap();
            authorize(&directory, &id, identity, Some(lease)).unwrap();
        }
        drop(attempt);
        assert!(authorize(&directory, &id, identity, Some(lease)).is_err());
        assert!(Attempt::begin(&directory, &id, identity).is_err());
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
    }

    #[test]
    fn finished_attempt_never_revalidates_its_ticket() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        directory
            .publish(&format!("{id}.json"), b"seal", || Ok(()))
            .unwrap();
        directory
            .publish(&format!("{id}.assignment"), b"assignment", || Ok(()))
            .unwrap();
        let attempt = Attempt::begin(&directory, &id, (1, 2)).unwrap();
        let old = attempt.lease;
        attempt.finish(&directory, &id).unwrap();
        let _next = Attempt::begin(&directory, &id, (1, 2)).unwrap();
        assert!(authorize(&directory, &id, (1, 2), Some(old)).is_err());
    }
}
