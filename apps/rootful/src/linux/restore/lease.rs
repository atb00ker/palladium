use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::restore::completion::{Completed, Envelope, Outcome, ResultRecord};
use crate::linux::restore::record::{MAX_RECORD, Record};
use crate::linux::restore::{DIRECTORY, IntentStore, MAX_INTENT};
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

pub(super) fn require_absent(directory: &RestoreDirectory, id: &str) -> Result<(), Error> {
    let name = marker(id);
    if !directory.absent(&name)? || !directory.absent(&format!(".{name}.pending"))? {
        return Err(Error::Pending);
    }
    Ok(())
}

pub(super) fn approval(
    directory: &RestoreDirectory,
    id: &str,
    record: &Record,
) -> Result<[u8; 32], Error> {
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
        require_absent(directory, id)?;
        if !directory.absent(&enrollment)?
            || !directory.absent(&format!("{id}.podman"))?
            || !directory.absent(&format!(".{id}.podman.pending"))?
        {
            return Err(Error::Approval);
        }
        return Ok(());
    };

    let attempt = directory.private(&name, OFlags::RDONLY)?;
    let active = Envelope::live(id, &attempt, lease.record)?;
    let owner = std::fs::metadata(format!("/proc/{}/fd/{}", lease.owner, lease.descriptor))?;
    if assignment != lease.assignment
        || (owner.dev(), owner.ino()) != lease.marker
        || approval(directory, id, &active.attempt)? != lease.approval
        || store::identity(&attempt)? != lease.marker
        || !matches!(attempt.try_lock(), Err(std::fs::TryLockError::WouldBlock))
    {
        return Err(Error::Approval);
    }
    Ok(())
}

pub(super) fn restore_directory() -> Result<Option<RestoreDirectory>, Error> {
    match RestoreDirectory::open(DIRECTORY) {
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

impl Assignment {
    pub(crate) fn require_no_attempt(&self) -> Result<(), Error> {
        if let Some(directory) = restore_directory()? {
            require_absent(&directory, &self.plan.container_id)?;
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
        store: &IntentStore,
        id: &str,
        assignment: (u64, u64),
        active: Envelope,
        predecessor: Option<&Completed>,
    ) -> Result<Self, Error> {
        if let Some(prior) = predecessor {
            if prior.successor(&active.request)?.is_some() {
                return Err(Error::Approval);
            }
        } else {
            active.request.initial()?;
        }
        let directory = &store.directory;
        let approved = approval(directory, id, &active.attempt)?;
        if let Some(prior) = predecessor {
            prior.recheck(store, id)?;
            prior.check_approval(approved)?;
        }
        let bytes = active.bytes()?;
        let file = directory.publish_record(
            &marker(id),
            &bytes,
            predecessor.is_some(),
            || {
                store.recheck_lock()?;
                if let Some(prior) = predecessor {
                    prior.before_replace(store, id)?;
                }
                if approval(directory, id, &active.attempt)? != approved {
                    return Err(Error::Approval);
                }
                Ok(())
            },
            || directory.sync(),
        )?;
        let lease = Lease {
            record: Sha256::digest(&bytes).into(),
            owner: std::process::id(),
            descriptor: file.as_raw_fd(),
            approval: approved,
            marker: store::identity(&file)?,
            assignment,
        };
        Ok(Self { file, lease })
    }

    pub(super) fn finish(
        self,
        store: &IntentStore,
        id: &str,
        outcome: Outcome,
        receipt: [u8; 32],
        check_receipt: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let name = marker(id);
        let marker = store.completed(&name)?;
        if store::identity(&marker)? != store::identity(&self.file)? {
            return Err(Error::Approval);
        }
        let mut active = Envelope::live(id, &marker, self.lease.record)?;
        let original = active.bytes()?;
        active.completed = Some(ResultRecord {
            outcome,
            receipt,
            approval: self.lease.approval,
        });
        let bytes = active.bytes()?;
        store.directory.publish_record(
            &name,
            &bytes,
            true,
            || {
                store.recheck_file(&name, &marker, MAX_RECORD, &original)?;
                if approval(&store.directory, id, &active.attempt)? != self.lease.approval {
                    return Err(Error::Approval);
                }
                check_receipt()
            },
            || store.directory.sync(),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::fixture;
    use crate::linux::restore::tests::TestDirectory;
    use crate::linux::restore::{Intent, IntentStore, Seal};

    use std::io::Write;

    use crate::linux::restore::completion::{Request, token};

    fn begin(temp: &TestDirectory, id: &str, identity: (u64, u64)) -> Result<Attempt, Error> {
        let store = IntentStore::lock_subject(temp.protected(), id)?;
        let record = record(&store.directory, id);
        let request = Request::new(&"a".repeat(64), "initial")?;
        Attempt::begin(
            &store,
            id,
            identity,
            Envelope::active(record, request),
            None,
        )
    }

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
        let intent = Intent::new(
            &plan,
            Sha256::digest(b"assignment").into(),
            [2; 32],
            crate::linux::restore::VERSION,
        );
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
        let attempt = begin(&temp, &id, identity).unwrap();
        let lease = attempt.lease;
        authorize(&directory, &id, identity, Some(lease)).unwrap();
        assert!(authorize(&directory, &id, (1, 3), Some(lease)).is_err());
        let wrong = Lease {
            record: [0; 32],
            ..lease
        };
        assert!(authorize(&directory, &id, identity, Some(wrong)).is_err());
        assert!(begin(&temp, &id, identity).is_err());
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
        assert!(begin(&temp, &id, identity).is_err());
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
    }

    #[test]
    fn finished_attempt_never_revalidates_its_ticket() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        enroll(&directory, &id);
        let attempt = begin(&temp, &id, (1, 2)).unwrap();
        let old = attempt.lease;
        let store = IntentStore::existing(temp.protected(), &id).unwrap();
        attempt
            .finish(&store, &id, Outcome::Exited, [3; 32], || Ok(()))
            .unwrap();
        let bytes = std::fs::read(temp.0.join(marker(&id))).unwrap();
        let prior = Completed::read(&store, &id).unwrap().unwrap();
        let original = Request::new(&"a".repeat(64), "initial").unwrap();
        assert_eq!(prior.successor(&original).unwrap(), Some(Outcome::Exited));
        let changed = Request::new(&"a".repeat(64), &token(&bytes)).unwrap();
        assert!(prior.successor(&changed).is_err());
        let next = Request::new(&"b".repeat(64), &token(&bytes)).unwrap();
        assert_eq!(prior.successor(&next).unwrap(), None);
        let active = Envelope::active(record(&directory, &id), next.clone());
        let next_attempt = Attempt::begin(&store, &id, (1, 2), active, Some(&prior)).unwrap();
        assert!(Completed::read(&store, &id).is_err());
        assert!(authorize(&directory, &id, (1, 2), Some(next_attempt.lease)).is_ok());
        next_attempt
            .finish(&store, &id, Outcome::Exited, [4; 32], || Ok(()))
            .unwrap();
        let newer = Completed::read(&store, &id).unwrap().unwrap();
        assert!(newer.successor(&original).is_err());
        assert_eq!(newer.successor(&next).unwrap(), Some(Outcome::Exited));
        assert!(authorize(&directory, &id, (1, 2), Some(old)).is_err());
        let current = std::fs::read(temp.0.join(marker(&id))).unwrap();
        let delayed = Request::new(&"c".repeat(64), &token(&bytes)).unwrap();
        let active = Envelope::active(record(&directory, &id), delayed);
        assert!(Attempt::begin(&store, &id, (1, 2), active, Some(&prior)).is_err());
        assert_eq!(std::fs::read(temp.0.join(marker(&id))).unwrap(), current);
        assert!(
            directory
                .absent(&format!(".{}.pending", marker(&id)))
                .unwrap()
        );
    }

    #[test]
    fn completion_rename_leaves_an_inhibiting_name_before_and_after_sync_failure() {
        for after_rename in [false, true] {
            let temp = TestDirectory::new();
            let directory = temp.protected();
            let id = "b".repeat(64);
            enroll(&directory, &id);
            let attempt = begin(&temp, &id, (1, 2)).unwrap();
            let name = marker(&id);
            let file = directory.private(&name, OFlags::RDONLY).unwrap();
            let mut active = Envelope::live(&id, &file, attempt.lease.record).unwrap();
            let original = active.bytes().unwrap();
            active.completed = Some(ResultRecord {
                outcome: Outcome::Exited,
                receipt: [3; 32],
                approval: attempt.lease.approval,
            });
            let completed = active.bytes().unwrap();
            let store = IntentStore::existing(temp.protected(), &id).unwrap();
            let result = directory.publish_record(
                &name,
                &completed,
                true,
                || {
                    store.recheck_file(&name, &file, MAX_RECORD, &original)?;
                    if after_rename {
                        Ok(())
                    } else {
                        Err(Error::Restore)
                    }
                },
                || {
                    assert!(after_rename);
                    assert_eq!(std::fs::read(temp.0.join(&name)).unwrap(), completed);
                    Err(Error::Restore)
                },
            );
            assert!(result.is_err());
            drop(attempt);

            let bytes = std::fs::read(temp.0.join(&name)).unwrap();
            assert_eq!(bytes, if after_rename { completed } else { original });
            assert!(Record::parse(&id, &bytes).is_err());
            assert!(authorize(&directory, &id, (1, 2), None).is_err());
            if after_rename {
                let observed = Completed::read(&store, &id).unwrap().unwrap();
                let plan = fixture(Engine::Docker);
                let digest = Sha256::digest(b"assignment").into();
                let seal = store.read_seal(&plan, digest).unwrap();
                assert!(
                    observed
                        .approve_synced(&store, &plan, digest, &seal, || Err(Error::Restore))
                        .is_err()
                );
                observed.approve(&store, &plan, digest, &seal).unwrap();
                assert!(
                    observed
                        .approve_synced(&store, &plan, digest, &seal, || {
                            std::fs::write(temp.0.join(&name), b"changed")?;
                            Ok(())
                        })
                        .is_err()
                );
            } else {
                assert!(Completed::read(&store, &id).is_err());
            }
        }
    }

    #[test]
    fn late_guard_refusal_keeps_the_original_pending_attempt() {
        use palladium_firewall_guard::Error as GuardError;

        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        enroll(&directory, &id);
        let attempt = begin(&temp, &id, (1, 2)).unwrap();
        let store = IntentStore::existing(temp.protected(), &id).unwrap();
        let name = marker(&id);
        let pending = format!(".{name}.pending");
        let original = std::fs::read(temp.0.join(&name)).unwrap();
        let refused = attempt.finish(&store, &id, Outcome::Exited, [3; 32], || {
            assert!(!directory.absent(&pending)?);
            Err(GuardError::Mismatch.into())
        });
        assert!(matches!(refused, Err(Error::Guard(GuardError::Mismatch))));
        assert_eq!(std::fs::read(temp.0.join(&name)).unwrap(), original);
        assert!(!directory.absent(&pending).unwrap());
        assert!(matches!(Completed::read(&store, &id), Err(Error::Pending)));
        assert!(authorize(&directory, &id, (1, 2), None).is_err());
    }

    #[test]
    fn altered_record_blocks_callbacks_and_completion() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        enroll(&directory, &id);
        let path = temp.0.join(marker(&id));
        let attempt = begin(&temp, &id, (1, 2)).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert!(Envelope::parse(&id, &original).is_ok());
        assert!(Record::parse(&id, &original).is_err());
        let mut changed = original.clone();
        changed.push(b' ');
        std::fs::write(&path, &changed).unwrap();
        assert!(authorize(&directory, &id, (1, 2), Some(attempt.lease)).is_err());
        let store = IntentStore::existing(temp.protected(), &id).unwrap();
        assert!(
            attempt
                .finish(&store, &id, Outcome::Exited, [3; 32], || Ok(()))
                .is_err()
        );
        drop(store);
        assert_eq!(std::fs::read(&path).unwrap(), changed);
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
    }

    #[test]
    fn drift_before_publication_refuses_lease() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        enroll(&directory, &id);
        let original_record = record(&directory, &id);
        for suffix in ["json", "assignment"] {
            let path = temp.0.join(format!("{id}.{suffix}"));
            let original = std::fs::read(&path).unwrap();
            std::fs::write(&path, b"changed").unwrap();
            let store = IntentStore::lock_subject(temp.protected(), &id).unwrap();
            let request = Request::new(&"a".repeat(64), "initial").unwrap();
            let bytes = serde_json::to_vec(&original_record).unwrap();
            let record = Record::parse(&id, &bytes).unwrap();
            assert!(
                Attempt::begin(&store, &id, (1, 2), Envelope::active(record, request), None)
                    .is_err()
            );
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
            format!(".{}.pending", marker(&id)),
        ] {
            ordinary().unwrap();
            directory.publish(&name, b"legacy", || Ok(())).unwrap();
            assert!(ordinary().is_err());
            std::fs::remove_file(temp.0.join(name)).unwrap();
        }
    }

    #[test]
    fn pending_only_and_missing_stable_lock_do_not_create_authority() {
        let temp = TestDirectory::new();
        let id = "b".repeat(64);
        let pending = format!(".{}.pending", marker(&id));
        temp.protected()
            .publish(&pending, b"interrupted", || Ok(()))
            .unwrap();
        assert!(require_absent(&temp.protected(), &id).is_err());
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
        assert!(IntentStore::existing(temp.protected(), &id).is_err());
        assert!(temp.protected().absent(&format!("{id}.lock")).unwrap());
    }

    #[test]
    fn successor_refuses_same_bytes_in_a_different_seal_inode() {
        let temp = TestDirectory::new();
        let id = "b".repeat(64);
        let directory = temp.protected();
        enroll(&directory, &id);
        let attempt = begin(&temp, &id, (1, 2)).unwrap();
        let store = IntentStore::existing(temp.protected(), &id).unwrap();
        attempt
            .finish(&store, &id, Outcome::Exited, [3; 32], || Ok(()))
            .unwrap();
        let completed = Completed::read(&store, &id).unwrap().unwrap();
        let before = std::fs::read(temp.0.join(marker(&id))).unwrap();
        let plan = fixture(Engine::Docker);
        let digest = Sha256::digest(b"assignment").into();
        let seal = store.read_seal(&plan, digest).unwrap();
        completed.approve(&store, &plan, digest, &seal).unwrap();
        let path = temp.0.join(&store.seal);
        std::fs::rename(&path, temp.0.join("old-seal")).unwrap();
        directory
            .publish(&store.seal, &seal.bytes, || Ok(()))
            .unwrap();
        assert!(completed.before_replace(&store, &id).is_err());
        let next = Request::new(&"b".repeat(64), &token(&before)).unwrap();
        let record = Record::new(&plan, digest, &seal).unwrap();
        assert!(
            Attempt::begin(
                &store,
                &id,
                (1, 2),
                Envelope::active(record, next),
                Some(&completed)
            )
            .is_err()
        );
        assert_eq!(std::fs::read(temp.0.join(marker(&id))).unwrap(), before);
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
        let attempt = begin(&temp, id, (1, 2)).unwrap();
        let launch =
            |plan: &Plan| authorize_subject(Some(&directory), plan, (1, 2), Some(attempt.lease));
        launch(&fixture(Engine::Docker)).unwrap();
        assert!(launch(&plan).is_err());
        assert!(launch(&fixture(Engine::Podman)).is_err());
    }
}
