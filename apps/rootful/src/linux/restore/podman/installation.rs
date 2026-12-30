use rustix::fs::OFlags;

use crate::linux::restore::podman::{MAX_BASELINE, Source, anchors, sample};
use crate::linux::restore::record::boot_id;
use crate::linux::restore::{IntentStore, require_no_tickets};
use crate::linux::store::{self, RestoreDirectory};
use crate::linux::{Error, Plan};

impl Source<'_> {
    fn install<T>(
        &self,
        transient: &RestoreDirectory,
        boot: &str,
        inspect: impl Fn(&Plan) -> Result<[u8; 32], Error>,
        attach: impl FnOnce() -> Result<(), Error>,
        admit: impl FnOnce() -> Result<T, Error>,
    ) -> Result<(), Error> {
        let id = &self.plan.container_id;
        let name = format!("{id}.json");
        let staged = transient.private(&name, OFlags::RDONLY)?;
        staged.try_lock().map_err(|_| Error::Approval)?;
        let approval = format!("{id}.podman");
        let baseline = self.store.completed(&approval)?;
        let approved = store::read(&baseline, MAX_BASELINE)?;
        let recheck = || {
            let current = transient.private(&name, OFlags::RDONLY)?;
            if boot_id()? != boot
                || !transient.absent(&format!(".{name}.pending"))?
                || store::identity(&current)? != store::identity(&staged)?
                || store::read(&current, store::MAX_ASSIGNMENT)? != self.bytes
            {
                return Err(Error::Approval);
            }
            require_no_tickets(transient, id)?;
            self.store
                .recheck(&approval, &baseline, MAX_BASELINE, &approved)?;
            self.recheck()
        };
        recheck()?;
        if self.snapshot(&inspect)? != approved {
            return Err(Error::Restore);
        }
        recheck()?;
        attach()?;
        // Never retire after a partial installation or failed observation.
        if self.snapshot(inspect)? != approved {
            return Err(Error::Restore);
        }
        let _admission = admit()?;
        recheck()
    }
}

pub(crate) fn install(id: &str, boot: &str) -> Result<(), Error> {
    if boot_id()? != boot {
        return Err(Error::Approval);
    }
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let anchors = anchors()?;
    let source = Source::open(&store, id, &anchors)?;
    let transient = RestoreDirectory::open(store::ROOT)?;
    let guard = &source.guard;
    let socket = source.plan.engine.endpoint()?;
    source.install(
        &transient,
        boot,
        |plan| sample(plan, &socket),
        || Ok(guard.install()?),
        || {
            let admission = guard.admit()?;
            socket.recheck()?;
            Ok(admission)
        },
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::linux::restore::podman::tests::assignment;
    use crate::linux::restore::podman::{ANCHOR, measure};
    use crate::linux::restore::tests::TestDirectory;

    struct Setup {
        root: TestDirectory,
        transient: TestDirectory,
        anchors: TestDirectory,
        store: IntentStore,
        id: String,
    }

    impl Setup {
        fn new() -> Self {
            let root = TestDirectory::new();
            let transient = TestDirectory::new();
            let anchors = TestDirectory::new();
            let id = "b".repeat(64);
            let store = IntentStore::lock(root.protected(), &id).unwrap();
            let bytes = assignment(&store, &id);
            transient
                .protected()
                .publish(&format!("{id}.json"), &bytes, || Ok(()))
                .unwrap();
            anchors
                .protected()
                .publish(ANCHOR, &[7; 32], || Ok(()))
                .unwrap();
            let baseline = measure(&store, &id, &anchors.protected(), |_| Ok([3; 32])).unwrap();
            store
                .directory
                .publish(&format!("{id}.podman"), &baseline, || Ok(()))
                .unwrap();
            Self {
                root,
                transient,
                anchors,
                store,
                id,
            }
        }

        fn check(&self, boot: &str) -> Result<(), Error> {
            let anchors = self.anchors.protected();
            let source = Source::open(&self.store, &self.id, &anchors)?;
            source.install(
                &self.transient.protected(),
                boot,
                |_| Ok([3; 32]),
                || panic!("unexpected guard installation"),
                || -> Result<(), Error> { panic!("unexpected admission") },
            )
        }
    }

    #[test]
    fn requires_same_boot_exact_staging_and_idle_subject() {
        let setup = Setup::new();
        let id = &setup.id;
        let boot = boot_id().unwrap();
        let name = format!("{id}.json");
        let directory = setup.transient.protected();
        assert!(setup.check("different boot").is_err());
        let locked = directory.private(&name, OFlags::RDONLY).unwrap();
        locked.try_lock().unwrap();
        assert!(setup.check(&boot).is_err());
        drop(locked);
        for conflict in [
            format!("{id}.armed"),
            format!("{id}.created"),
            format!("{id}.started"),
            format!(".{name}.pending"),
        ] {
            directory
                .publish(&conflict, b"preserve", || Ok(()))
                .unwrap();
            assert!(setup.check(&boot).is_err());
            let path = setup.transient.0.join(conflict);
            assert_eq!(fs::read(&path).unwrap(), b"preserve");
            fs::remove_file(path).unwrap();
        }
        let path = setup.transient.0.join(name);
        let mut bytes = fs::read(&path).unwrap();
        bytes.push(b' ');
        fs::write(&path, bytes).unwrap();
        assert!(setup.check(&boot).is_err());
        fs::remove_file(path).unwrap();
        assert!(setup.check(&boot).is_err());
    }

    #[test]
    fn installs_once_under_lock_and_rechecks_empty_guard() {
        use std::cell::RefCell;
        let setup = Setup::new();
        let anchors = setup.anchors.protected();
        let source = Source::open(&setup.store, &setup.id, &anchors).unwrap();
        let transient = setup.transient.protected();
        let events = RefCell::new(Vec::new());
        source
            .install(
                &transient,
                &boot_id().unwrap(),
                |_| {
                    events.borrow_mut().push("inspect");
                    Ok([3; 32])
                },
                || {
                    assert!(IntentStore::existing(setup.root.protected(), &setup.id).is_err());
                    let file = transient.private(&format!("{}.json", setup.id), OFlags::RDONLY)?;
                    assert!(file.try_lock().is_err());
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
        assert_eq!(fs::read_dir(&setup.transient.0).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&setup.root.0).unwrap().count(), 3);
    }

    #[test]
    fn refuses_drift_before_during_and_after_installation() {
        use std::cell::Cell;
        let setup = Setup::new();
        let anchors = setup.anchors.protected();
        let source = Source::open(&setup.store, &setup.id, &anchors).unwrap();
        let transient = setup.transient.protected();
        let boot = boot_id().unwrap();
        let attached = Cell::new(false);
        let attach = || {
            attached.set(true);
            Ok(())
        };
        let reject = || -> Result<(), Error> { panic!("unexpected admission") };
        assert!(
            source
                .install(&transient, &boot, |_| Ok([8; 32]), attach, reject)
                .is_err()
        );
        assert!(!attached.get());
        assert!(
            source
                .install(
                    &transient,
                    &boot,
                    |_| Ok([3; 32]),
                    || Err(Error::Isolation),
                    reject
                )
                .is_err()
        );
        assert!(
            source
                .install(
                    &transient,
                    &boot,
                    |_| if attached.get() {
                        Err(Error::Engine)
                    } else {
                        Ok([3; 32])
                    },
                    attach,
                    reject
                )
                .is_err()
        );
        assert!(attached.get());
        assert!(
            source
                .install(
                    &transient,
                    &boot,
                    |_| Ok([3; 32]),
                    attach,
                    || Err::<(), _>(Error::Isolation)
                )
                .is_err()
        );
        assert!(
            source
                .install(
                    &transient,
                    &boot,
                    |_| Ok([3; 32]),
                    attach,
                    || { transient.publish(&format!("{}.armed", setup.id), b"keep", || Ok(())) }
                )
                .is_err()
        );
        assert_eq!(
            fs::read(setup.transient.0.join(format!("{}.armed", setup.id))).unwrap(),
            b"keep"
        );
    }

    #[test]
    fn rejects_replaced_sources_even_with_identical_bytes() {
        for suffix in ["assignment", "podman", "anchor", "staged"] {
            let setup = Setup::new();
            let anchors = setup.anchors.protected();
            let source = Source::open(&setup.store, &setup.id, &anchors).unwrap();
            let path = match suffix {
                "anchor" => setup.anchors.0.join(ANCHOR),
                "staged" => setup.transient.0.join(format!("{}.json", setup.id)),
                _ => setup.root.0.join(format!("{}.{suffix}", setup.id)),
            };
            let result = source.install(
                &setup.transient.protected(),
                &boot_id().unwrap(),
                |_| Ok([3; 32]),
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
        }
    }
}
