use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::restore::record::Record;
use crate::linux::restore::{DIRECTORY, MAX_INTENT};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Engine, Error, Plan};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lease {
    record: [u8; 32],
    marker: (u64, u64),
    owner: u32,
    descriptor: i32,
    approval: [u8; 32],
    assignment: (u64, u64),
}

pub(super) fn marker(id: &str) -> String {
    format!("{id}.attempt")
}

fn approval(directory: &RestoreDirectory, id: &str, record: &Record) -> Result<[u8; 32], Error> {
    let mut digest = Sha256::new();
    let (seal, assignment) = record.fingerprints();
    for (suffix, limit, expected) in [
        ("json", MAX_INTENT, seal),
        ("assignment", store::MAX_ASSIGNMENT, assignment),
    ] {
        let name = format!("{id}.{suffix}");
        if !directory.absent(&format!(".{name}.pending"))? {
            return Err(Error::Approval);
        }
        let file = directory.private(&name, OFlags::RDONLY)?;
        let (device, inode) = store::identity(&file)?;
        digest.update(device.to_ne_bytes());
        digest.update(inode.to_ne_bytes());
        if <[u8; 32]>::from(Sha256::digest(store::read(&file, limit)?)) != expected {
            return Err(Error::Approval);
        }
        digest.update(expected);
    }
    Ok(digest.finalize().into())
}

fn authorize_subject(
    directory: Option<&RestoreDirectory>,
    plan: &Plan,
    assignment: (u64, u64),
    lease: Option<Lease>,
) -> Result<(), Error> {
    if plan.instance.is_some() != lease.is_some()
        || (plan.engine != Engine::Docker && lease.is_some())
    {
        return Err(Error::Approval);
    }
    let Some(directory) = directory else {
        return if lease.is_none() {
            Ok(())
        } else {
            Err(Error::Approval)
        };
    };
    authorize(directory, &plan.container_id, assignment, lease)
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
        if !directory.absent(&enrollment)?
            || !directory.absent(&name)?
            || !directory.absent(&format!("{id}.podman"))?
            || !directory.absent(&format!(".{id}.podman.pending"))?
        {
            return Err(Error::Approval);
        }
        return Ok(());
    };

    let attempt = directory.private(&name, OFlags::RDONLY)?;
    let record = Record::current(id, &attempt, lease.record)?;
    let owner = std::fs::metadata(format!("/proc/{}/fd/{}", lease.owner, lease.descriptor))?;
    if assignment != lease.assignment
        || (owner.dev(), owner.ino()) != lease.marker
        || approval(directory, id, &record)? != lease.approval
        || store::identity(&attempt)? != lease.marker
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
        authorize_subject(
            restore_directory()?.as_ref(),
            &self.plan,
            self.identity()?,
            lease,
        )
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
        record: &Record,
    ) -> Result<Self, Error> {
        let approval = approval(directory, id, record)?;
        let bytes = serde_json::to_vec(record).map_err(|_| Error::Approval)?;
        let mut file =
            directory.private(&marker(id), OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?;
        file.try_lock().map_err(|_| Error::Approval)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        directory.sync()?;
        let lease = Lease {
            record: Sha256::digest(&bytes).into(),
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
        if store::identity(&marker)? != store::identity(&self.file)? {
            return Err(Error::Approval);
        }
        Record::current(id, &marker, self.lease.record)?;
        directory.remove(&name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::fixture;
    use crate::linux::restore::tests::TestDirectory;
    use crate::linux::restore::{Intent, IntentStore, Seal};

    fn record(directory: &RestoreDirectory, id: &str) -> Record {
        let digest = Sha256::digest(b"assignment").into();
        let plan = fixture(Engine::Docker);
        let file = directory
            .private(&format!("{id}.json"), OFlags::RDONLY)
            .unwrap();
        let bytes = store::read(&file, MAX_INTENT).unwrap();
        let seal = Seal {
            intent: serde_json::from_slice(&bytes).unwrap(),
            bytes,
            file,
        };
        Record::new(&plan, digest, &seal).unwrap()
    }

    fn enroll(directory: &RestoreDirectory, id: &str) {
        let plan = fixture(Engine::Docker);
        let intent = Intent::new(&plan, Sha256::digest(b"assignment").into(), [2; 32]);
        let seal = serde_json::to_vec(&intent).unwrap();
        directory
            .publish(&format!("{id}.json"), &seal, || Ok(()))
            .unwrap();
        directory
            .publish(&format!("{id}.assignment"), b"assignment", || Ok(()))
            .unwrap();
    }

    #[test]
    fn only_a_live_matching_attempt_can_use_an_enrollment() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        let identity = (1, 2);
        authorize(&directory, &id, identity, None).unwrap();
        enroll(&directory, &id);
        assert!(authorize(&directory, &id, identity, None).is_err());
        let attempt = Attempt::begin(&directory, &id, identity, &record(&directory, &id)).unwrap();
        let lease = attempt.lease;
        authorize(&directory, &id, identity, Some(lease)).unwrap();
        assert!(authorize(&directory, &id, (1, 3), Some(lease)).is_err());
        let wrong = Lease {
            record: [0; 32],
            ..lease
        };
        assert!(authorize(&directory, &id, identity, Some(wrong)).is_err());
        assert!(Attempt::begin(&directory, &id, identity, &record(&directory, &id)).is_err());
        for suffix in ["json", "assignment"] {
            let original = std::fs::read(temp.0.join(format!("{id}.{suffix}"))).unwrap();
            let mut file = directory
                .private(&format!("{id}.{suffix}"), OFlags::WRONLY)
                .unwrap();
            file.write_all(b"changed").unwrap();
            assert!(authorize(&directory, &id, identity, Some(lease)).is_err());
            drop(file);
            let mut file = directory
                .private(&format!("{id}.{suffix}"), OFlags::WRONLY | OFlags::TRUNC)
                .unwrap();
            file.write_all(&original).unwrap();
            authorize(&directory, &id, identity, Some(lease)).unwrap();
        }
        drop(attempt);
        assert!(authorize(&directory, &id, identity, Some(lease)).is_err());
        assert!(Attempt::begin(&directory, &id, identity, &record(&directory, &id)).is_err());
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
    }

    #[test]
    fn finished_attempt_never_revalidates_its_ticket() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        enroll(&directory, &id);
        let attempt = Attempt::begin(&directory, &id, (1, 2), &record(&directory, &id)).unwrap();
        let old = attempt.lease;
        attempt.finish(&directory, &id).unwrap();
        let _next = Attempt::begin(&directory, &id, (1, 2), &record(&directory, &id)).unwrap();
        assert!(authorize(&directory, &id, (1, 2), Some(old)).is_err());
    }

    #[test]
    fn altered_record_blocks_callbacks_and_completion() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        enroll(&directory, &id);
        let record = record(&directory, &id);
        let path = temp.0.join(marker(&id));
        let attempt = Attempt::begin(&directory, &id, (1, 2), &record).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert_eq!(original, serde_json::to_vec(&record).unwrap());
        let mut changed = original.clone();
        changed.push(b' ');
        std::fs::write(&path, &changed).unwrap();
        assert!(authorize(&directory, &id, (1, 2), Some(attempt.lease)).is_err());
        assert!(attempt.finish(&directory, &id).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), changed);
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
    }

    #[test]
    fn drift_before_publication_refuses_lease() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        enroll(&directory, &id);
        let record = record(&directory, &id);
        for suffix in ["json", "assignment"] {
            let path = temp.0.join(format!("{id}.{suffix}"));
            let original = std::fs::read(&path).unwrap();
            std::fs::write(&path, b"changed").unwrap();
            assert!(Attempt::begin(&directory, &id, (1, 2), &record).is_err());
            assert!(directory.absent(&marker(&id)).unwrap());
            std::fs::write(&path, original).unwrap();
        }
    }

    #[test]
    fn durable_records_prevent_downgrade_to_ordinary_launch() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        let mut plan = fixture(Engine::Podman);
        plan.instance = None;
        let ordinary = || authorize_subject(Some(&directory), &plan, (1, 2), None);
        for name in [
            format!("{id}.assignment"),
            format!(".{id}.assignment.pending"),
            format!("{id}.podman"),
            format!(".{id}.podman.pending"),
            marker(&id),
        ] {
            ordinary().unwrap();
            directory.publish(&name, b"legacy", || Ok(())).unwrap();
            assert!(ordinary().is_err());
            std::fs::remove_file(temp.0.join(name)).unwrap();
        }
    }

    #[test]
    fn podman_observations_cannot_arm_a_launch() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let mut plan = fixture(Engine::Podman);
        plan.instance = Some("podman-main".into());
        assert!(authorize_subject(None, &plan, (1, 2), None).is_err());
        assert!(authorize_subject(Some(&directory), &plan, (1, 2), None).is_err());
        plan.instance = None;
        authorize_subject(None, &plan, (1, 2), None).unwrap();
        authorize_subject(Some(&directory), &plan, (1, 2), None).unwrap();
        let id = &plan.container_id;
        enroll(&directory, id);
        let attempt = Attempt::begin(&directory, id, (1, 2), &record(&directory, id)).unwrap();
        let launch =
            |plan: &Plan| authorize_subject(Some(&directory), plan, (1, 2), Some(attempt.lease));
        launch(&fixture(Engine::Docker)).unwrap();
        assert!(launch(&plan).is_err());
        assert!(launch(&fixture(Engine::Podman)).is_err());
    }
}
