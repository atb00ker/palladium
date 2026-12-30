//! A snapshot for administrators. No status authorizes a retry.
use std::fs::File;
use std::io::{self, Write};

use rustix::fs::OFlags;

use crate::linux::Error;
use crate::linux::restore::{IntentStore, endpoint, lease, require_no_tickets};
use crate::linux::store::{self, RestoreDirectory};

#[derive(Debug, PartialEq, Eq)]
enum Status {
    Missing,
    Busy,
    Records,
    Armed,
    Created,
    Started,
    Assignment,
    Docker,
    Seal,
    Guard,
    Unproven,
}

impl Status {
    fn message(&self) -> &'static str {
        match self {
            Self::Missing => {
                "no_marker No attempt marker was observed. This does not authorize a start."
            }
            Self::Busy => {
                "busy Another operation holds a required lock. Check again after it completes."
            }
            Self::Records => {
                "records_unverified The restore directory, lock or attempt record is missing, unsafe or changed."
            }
            Self::Armed => "armed_record An armed permit file remains. Its validity is unknown.",
            Self::Created => {
                "created_record An OCI create record remains. Its validity is unknown."
            }
            Self::Started => {
                "started_record A start receipt remains. Docker completion is unverified."
            }
            Self::Assignment => {
                "assignment_unverified The boot-local records or enrollment are missing, unsafe or inconsistent."
            }
            Self::Docker => {
                "docker_unverified Could not verify the stopped Docker subject and runtime."
            }
            Self::Seal => {
                "seal_unverified The v1 seal is missing, stale or inconsistent with the stopped subject."
            }
            Self::Guard => {
                "guard_unverified Could not verify the empty guarded cgroup and its policy."
            }
            Self::Unproven => {
                "quiescence_unproven The stopped subject, seal and empty guard match. An outstanding Docker start cannot be excluded."
            }
        }
    }
}

struct Pending {
    store: IntentStore,
    file: File,
    nonce: [u8; 32],
}

impl Pending {
    fn read(directory: RestoreDirectory, id: &str) -> Result<Option<Self>, Error> {
        let marker = lease::marker(id);
        if directory.absent(&marker)? {
            return Ok(None);
        }
        let lock = directory.private(&format!("{id}.lock"), OFlags::RDONLY)?;
        lock.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => Error::Pending,
            std::fs::TryLockError::Error(_) => Error::Restore,
        })?;
        let store = IntentStore::from_locked(directory, id, lock)?;
        // Never take the attempt lock. The callback checks that lock for liveness.
        let file = store.completed(&marker)?;
        let nonce = store::read(&file, 32)?
            .try_into()
            .map_err(|_| Error::Restore)?;
        Ok(Some(Self { store, file, nonce }))
    }

    fn recheck(&self, id: &str) -> Result<(), Error> {
        self.store
            .recheck(&lease::marker(id), &self.file, 32, &self.nonce)
    }
}

fn phase(transient: &RestoreDirectory, id: &str) -> Result<Option<Status>, Error> {
    let mut found = None;
    for (suffix, status) in [
        ("armed", Status::Armed),
        ("created", Status::Created),
        ("started", Status::Started),
    ] {
        let name = format!("{id}.{suffix}");
        if !transient.absent(&name)? {
            transient.private(&name, OFlags::RDONLY)?;
            if found.replace(status).is_some() {
                return Err(Error::Approval);
            }
        }
    }
    Ok(found)
}

fn verify(store: &IntentStore, transient: &RestoreDirectory, id: &str) -> Result<Status, Error> {
    if let Some(record) = phase(transient, id)? {
        return Ok(record);
    }
    let name = format!("{id}.json");
    if !transient.absent(&format!(".{name}.pending"))? {
        return Ok(Status::Assignment);
    }
    let assignment = transient.private(&name, OFlags::RDONLY)?;
    if let Err(error) = assignment.try_lock() {
        return Ok(match error {
            std::fs::TryLockError::WouldBlock => Status::Busy,
            std::fs::TryLockError::Error(_) => Status::Assignment,
        });
    }
    require_no_tickets(transient, id)?;
    let bytes = store::read(&assignment, store::MAX_ASSIGNMENT)?;
    let (plan, digest) = store::parse_assignment(id, &bytes)?;
    let enrollment = store.completed(&store.assignment)?;
    store.recheck(
        &store.assignment,
        &enrollment,
        store::MAX_ASSIGNMENT,
        &bytes,
    )?;
    let Ok(socket) = endpoint(&plan) else {
        return Ok(Status::Docker);
    };
    let seal = match store.check_seal(&plan, digest, &socket) {
        Ok(seal) => seal,
        Err(Error::Restore) => return Ok(Status::Seal),
        Err(_) => return Ok(Status::Docker),
    };
    let Ok(_guard) = plan.guard()?.admit() else {
        return Ok(Status::Guard);
    };
    let current = transient.private(&name, OFlags::RDONLY)?;
    if store::identity(&current)? != store::identity(&assignment)?
        || store::read(&current, store::MAX_ASSIGNMENT)? != bytes
        || !transient.absent(&format!(".{name}.pending"))?
    {
        return Ok(Status::Assignment);
    }
    require_no_tickets(transient, id)?;
    store.recheck(
        &store.assignment,
        &enrollment,
        store::MAX_ASSIGNMENT,
        &bytes,
    )?;
    if seal.recheck(store).is_err() || store.check_seal(&plan, digest, &socket).is_err() {
        return Ok(Status::Seal);
    }
    Ok(Status::Unproven)
}

fn inspect(directory: RestoreDirectory, root: &str, id: &str) -> Status {
    let pending = match Pending::read(directory, id) {
        Ok(Some(pending)) => pending,
        Ok(None) => return Status::Missing,
        Err(Error::Pending) => return Status::Busy,
        Err(_) => return Status::Records,
    };
    let status = RestoreDirectory::open(root)
        .and_then(|transient| verify(&pending.store, &transient, id))
        .unwrap_or(Status::Assignment);
    if pending.recheck(id).is_err() {
        return Status::Records;
    }
    status
}

pub(crate) fn report(id: &str) -> Result<(), Error> {
    let status = match IntentStore::directory() {
        Ok(directory) => inspect(directory, store::ROOT, id),
        Err(_) => Status::Records,
    };
    writeln!(io::stdout().lock(), "{}", status.message())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::restore::tests::TestDirectory;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn observing_never_creates_a_lock_or_releases_an_attempt() {
        let temp = TestDirectory::new();
        let id = "b".repeat(64);
        let root = temp.0.to_str().unwrap();
        let inspect = || inspect(temp.protected(), root, &id);
        assert_eq!(inspect(), Status::Missing);
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
        let marker = lease::marker(&id);
        temp.protected()
            .publish(&marker, &[7; 32], || Ok(()))
            .unwrap();
        assert_eq!(inspect(), Status::Records);
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
        let name = format!("{id}.lock");
        let lock = temp
            .protected()
            .private(&name, OFlags::RDWR | OFlags::CREATE)
            .unwrap();
        lock.try_lock().unwrap();
        assert_eq!(inspect(), Status::Busy);
        drop(lock);
        assert_eq!(inspect(), Status::Assignment);
        assert_eq!(fs::read(temp.0.join(&marker)).unwrap(), [7; 32]);
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
    }

    #[test]
    fn snapshot_does_not_supply_liveness_and_rejects_replaced_marker() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        let marker = lease::marker(&id);
        drop(IntentStore::lock(temp.protected(), &id).unwrap());
        directory.publish(&marker, &[7; 32], || Ok(())).unwrap();
        let snapshot = Pending::read(temp.protected(), &id).unwrap().unwrap();
        let file = directory.private(&marker, OFlags::RDONLY).unwrap();
        file.try_lock().unwrap();
        snapshot.recheck(&id).unwrap();
        fs::remove_file(temp.0.join(&marker)).unwrap();
        directory.publish(&marker, &[7; 32], || Ok(())).unwrap();
        assert!(snapshot.recheck(&id).is_err());
    }

    #[test]
    fn outstanding_phase_is_never_consumed_or_trusted() {
        let temp = TestDirectory::new();
        let id = "b".repeat(64);
        let directory = temp.protected();
        let marker = lease::marker(&id);
        drop(IntentStore::lock(temp.protected(), &id).unwrap());
        directory.publish(&marker, &[9; 32], || Ok(())).unwrap();
        let inspect = || inspect(temp.protected(), temp.0.to_str().unwrap(), &id);
        for (suffix, status) in [
            ("armed", Status::Armed),
            ("created", Status::Created),
            ("started", Status::Started),
        ] {
            let name = format!("{id}.{suffix}");
            directory.publish(&name, b"private", || Ok(())).unwrap();
            assert_eq!(inspect(), status);
            assert_eq!(fs::read(temp.0.join(&name)).unwrap(), b"private");
            fs::remove_file(temp.0.join(name)).unwrap();
        }
        symlink("missing", temp.0.join(format!("{id}.armed"))).unwrap();
        assert_eq!(inspect(), Status::Assignment);
        fs::write(temp.0.join(&marker), b"short").unwrap();
        assert_eq!(inspect(), Status::Records);
    }
}
