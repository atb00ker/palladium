//! Restore containment only. The unresolved attempt must keep inhibiting starts.
use std::fs::File;
use std::io::{self, Write};

use crate::linux::restore::record::Pending;
use crate::linux::restore::staged::Staged;
use crate::linux::restore::{Intent, IntentStore, Seal, endpoint};
use crate::linux::store::{self, RestoreDirectory};
use crate::linux::{Error, Plan};

struct Recovery {
    pending: Pending,
    enrollment: File,
    bytes: Vec<u8>,
    plan: Plan,
    digest: [u8; 32],
    seal: Seal,
}

impl Recovery {
    fn open(directory: RestoreDirectory, id: &str, boot: &str) -> Result<Self, Error> {
        let pending = Pending::read(directory, id)?.ok_or(Error::Restore)?;
        let record = pending.prior(boot)?;
        let store = &pending.store;
        let enrollment = store.completed(&store.assignment)?;
        let bytes = store::read(&enrollment, store::MAX_ASSIGNMENT)?;
        let (plan, digest) = store::parse_assignment(id, &bytes)?;
        let seal = store.read_seal(&plan, digest)?;
        record.check(&plan, digest, &seal)?;
        Ok(Self {
            pending,
            enrollment,
            bytes,
            plan,
            digest,
            seal,
        })
    }

    fn install<T>(
        &self,
        transient: &RestoreDirectory,
        boot: &str,
        inspect: impl Fn() -> Result<Intent, Error>,
        attach: impl FnOnce() -> Result<(), Error>,
        admit: impl FnOnce() -> Result<T, Error>,
    ) -> Result<(), Error> {
        let id = &self.plan.container_id;
        let store = &self.pending.store;
        let staged = Staged::lock(transient, id, boot, &self.bytes)?;
        staged.install(
            || {
                self.pending.recheck(id)?;
                self.seal.recheck(store)?;
                store.recheck(
                    &store.assignment,
                    &self.enrollment,
                    store::MAX_ASSIGNMENT,
                    &self.bytes,
                )
            },
            || {
                if inspect()? != self.seal.intent {
                    return Err(Error::Restore);
                }
                Ok(())
            },
            attach,
            admit,
        )
    }
}

pub(crate) fn install(id: &str, boot: &str) -> Result<(), Error> {
    let source = Recovery::open(IntentStore::directory()?, id, boot)?;
    let transient = RestoreDirectory::open(store::ROOT)?;
    let guard = source.plan.guard()?;
    let socket = endpoint(&source.plan)?;
    source.install(
        &transient,
        boot,
        || {
            Intent::current(
                &source.plan,
                source.digest,
                &socket,
                source.seal.intent.version,
            )
        },
        || Ok(guard.install()?),
        || {
            let admission = guard.admit()?;
            socket.recheck()?;
            Ok(admission)
        },
    )?;
    writeln!(
        io::stdout().lock(),
        "guard_installed The attempt remains unresolved. Starts remain inhibited."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use rustix::fs::OFlags;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::linux::restore::lease::marker;
    use crate::linux::restore::record::{Record, boot_id};
    use crate::linux::restore::tests::TestDirectory;

    struct Setup {
        root: TestDirectory,
        transient: TestDirectory,
        id: String,
        boot: String,
        prior: Vec<u8>,
        current: Vec<u8>,
    }

    impl Setup {
        fn new() -> Self {
            let root = TestDirectory::new();
            let transient = TestDirectory::new();
            let id = "b".repeat(64);
            let store = IntentStore::lock(root.protected(), &id).unwrap();
            let bytes = serde_json::to_vec(&json!({
                "engine":"docker","instance":"docker-main","container_id":id,
                "image_id":"c".repeat(64),"network":"bridge1",
                "target":{"kind":"container","id":"a".repeat(64)},
                "nonce":vec![1;16],"generation":1,"rule":{"mode":"block","sites":[]},
            }))
            .unwrap();
            let (plan, digest) = store::parse_assignment(&id, &bytes).unwrap();
            let seal = serde_json::to_vec(&Intent::new(
                &plan,
                digest,
                [4; 32],
                crate::linux::restore::VERSION,
            ))
            .unwrap();
            store
                .directory
                .publish(&store.seal, &seal, || Ok(()))
                .unwrap();
            store
                .directory
                .publish(&store.assignment, &bytes, || Ok(()))
                .unwrap();
            transient
                .protected()
                .publish(&store.seal, &bytes, || Ok(()))
                .unwrap();
            let seal = store.read_seal(&plan, digest).unwrap();
            let record = Record::new(&plan, digest, &seal).unwrap();
            let boot = boot_id().unwrap();
            let mut other = boot.clone();
            other.replace_range(0..1, if boot.starts_with('0') { "1" } else { "0" });
            let current = serde_json::to_string(&record).unwrap();
            let prior = current.replace(&boot, &other).into_bytes();
            store
                .directory
                .publish(&marker(&id), &prior, || Ok(()))
                .unwrap();
            Self {
                root,
                transient,
                id,
                boot,
                prior,
                current: current.into_bytes(),
            }
        }

        fn open(&self) -> Result<Recovery, Error> {
            Recovery::open(self.root.protected(), &self.id, &self.boot)
        }

        fn inhibited(&self) {
            assert!(matches!(
                IntentStore::lock(self.root.protected(), &self.id),
                Err(Error::Pending)
            ));
            let name = marker(&self.id);
            assert_eq!(fs::read(self.root.0.join(&name)).unwrap(), self.prior);
            let marker = self
                .root
                .protected()
                .private(&name, OFlags::RDONLY)
                .unwrap();
            assert!(
                Record::current(&self.id, &marker, Sha256::digest(&self.prior).into()).is_err()
            );
            assert_eq!(fs::read_dir(&self.root.0).unwrap().count(), 4);
            assert_eq!(fs::read_dir(&self.transient.0).unwrap().count(), 1);
        }
    }

    #[test]
    fn only_a_strict_prior_boot_record_qualifies() {
        let setup = Setup::new();
        let path = setup.root.0.join(marker(&setup.id));
        assert!(Recovery::open(setup.root.protected(), &setup.id, "wrong boot").is_err());
        let mut padded = setup.prior.clone();
        padded.push(b' ');
        for invalid in [setup.current, vec![1; 32], b"{}".to_vec(), padded] {
            fs::write(&path, &invalid).unwrap();
            assert!(Recovery::open(setup.root.protected(), &setup.id, &setup.boot).is_err());
            assert_eq!(fs::read(&path).unwrap(), invalid);
        }
        fs::remove_file(&path).unwrap();
        assert!(Recovery::open(setup.root.protected(), &setup.id, &setup.boot).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn rejects_drift_in_approved_inputs() {
        for suffix in ["assignment", "json"] {
            let setup = Setup::new();
            let path = setup.root.0.join(format!("{}.{suffix}", setup.id));
            let mut bytes = fs::read(&path).unwrap();
            bytes.push(b' ');
            fs::write(&path, bytes).unwrap();
            assert!(setup.open().is_err());
            setup.inhibited();
        }
    }

    #[test]
    fn restoring_the_guard_never_releases_the_attempt() {
        let setup = Setup::new();
        let source = setup.open().unwrap();
        let transient = setup.transient.protected();
        let events = RefCell::new(Vec::new());
        source
            .install(
                &transient,
                &setup.boot,
                || {
                    events.borrow_mut().push("inspect");
                    Ok(source.seal.intent.clone())
                },
                || {
                    assert!(setup.open().is_err());
                    let file = transient.private(&format!("{}.json", setup.id), OFlags::RDONLY)?;
                    assert!(file.try_lock().is_err());
                    let attempt = setup
                        .root
                        .protected()
                        .private(&marker(&setup.id), OFlags::RDONLY)?;
                    attempt.try_lock().unwrap();
                    events.borrow_mut().push("install");
                    Ok(())
                },
                || {
                    events.borrow_mut().push("admit");
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(*events.borrow(), ["inspect", "install", "inspect", "admit"]);
        drop(source);
        setup.inhibited();
    }

    #[test]
    fn retains_the_barrier_on_every_failure() {
        let setup = Setup::new();
        let source = setup.open().unwrap();
        let transient = setup.transient.protected();
        for failure in ["stopped", "seal", "install", "changed", "admit"] {
            let attached = Cell::new(false);
            let result = source.install(
                &transient,
                &setup.boot,
                || {
                    if failure == "stopped" {
                        return Err(Error::Engine);
                    }
                    let mut current = source.seal.intent.clone();
                    if failure == "seal" || failure == "changed" && attached.get() {
                        current.metadata = [7; 32];
                    }
                    Ok(current)
                },
                || {
                    if failure == "install" {
                        return Err(Error::Isolation);
                    }
                    attached.set(true);
                    Ok(())
                },
                || {
                    if failure == "admit" {
                        return Err(Error::Isolation);
                    }
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert_eq!(attached.get(), matches!(failure, "changed" | "admit"));
        }
        drop(source);
        setup.inhibited();
    }

    #[test]
    fn outstanding_tickets_are_never_consumed() {
        let setup = Setup::new();
        let source = setup.open().unwrap();
        let transient = setup.transient.protected();
        for phase in ["armed", "created", "started"] {
            let name = format!("{}.{phase}", setup.id);
            transient.publish(&name, b"keep", || Ok(())).unwrap();
            assert!(
                source
                    .install(
                        &transient,
                        &setup.boot,
                        || panic!("unexpected inspection"),
                        || panic!("unexpected installation"),
                        || -> Result<(), Error> { panic!("unexpected admission") }
                    )
                    .is_err()
            );
            let path = setup.transient.0.join(name);
            assert_eq!(fs::read(&path).unwrap(), b"keep");
            fs::remove_file(path).unwrap();
        }
        drop(source);
        setup.inhibited();
    }

    #[test]
    fn detects_replaced_marker_or_seal_during_installation() {
        for suffix in ["attempt", "json", "assignment", "lock"] {
            let setup = Setup::new();
            let source = setup.open().unwrap();
            let path = setup.root.0.join(format!("{}.{suffix}", setup.id));
            let result = source.install(
                &setup.transient.protected(),
                &setup.boot,
                || Ok(source.seal.intent.clone()),
                || {
                    let bytes = fs::read(&path)?;
                    fs::remove_file(&path)?;
                    fs::write(&path, bytes)?;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
                    Ok(())
                },
                || Ok(()),
            );
            assert!(result.is_err());
            drop(source);
            setup.inhibited();
        }
    }
}
