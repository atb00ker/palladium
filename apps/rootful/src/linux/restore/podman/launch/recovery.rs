//! Re-establish containment only. Never open the prior attempt as a live
//! lease, write a receipt, or consume or replace the unresolved barrier.
use std::fs::File;
use std::io::{self, Write};

use rustix::fs::OFlags;

use crate::linux::restore::podman::launch::acquisition::StoppedEvidence;
use crate::linux::restore::podman::launch::phases::Journal;
use crate::linux::restore::podman::launch::proof::{Approval, Attempt, observe};
use crate::linux::restore::podman::launch::restart::SealedStop;
use crate::linux::restore::podman::launch::{StoppedObservation, inspect_stopped};
use crate::linux::restore::podman::{ANCHOR, MAX_BASELINE, anchors, snapshot_bytes};
use crate::linux::restore::staged::Staged;
use crate::linux::restore::{IntentStore, lease};
use crate::linux::store::{self, RestoreDirectory};
use crate::linux::{Error, GuardProfile, Plan};

struct Prior<'a> {
    store: &'a IntentStore,
    marker: File,
    bytes: Vec<u8>,
    persistent: [u8; 32],
    acquisition: Option<(StoppedEvidence, [u8; 32])>,
    stopped: Option<SealedStop>,
    label: String,
    enrollment: File,
    assignment: Vec<u8>,
    digest: [u8; 32],
    plan: Plan,
    baseline: File,
    approved: Vec<u8>,
    anchors: &'a RestoreDirectory,
    anchor: File,
    token: Vec<u8>,
}

impl<'a> Prior<'a> {
    fn open(
        store: &'a IntentStore,
        anchors: &'a RestoreDirectory,
        id: &str,
        boot: &str,
    ) -> Result<Self, Error> {
        // Only the stable restore lock is held here. A lock on the marker
        // itself would be observable as evidence of a live supervisor.
        let marker = store.completed(&lease::marker(id))?;
        let bytes = store::read(&marker, 4096)?;
        let enrollment = store.completed(&store.assignment)?;
        let assignment = store::read(&enrollment, store::MAX_ASSIGNMENT)?;
        let (plan, digest) = store::parse_assignment(id, &assignment)?;
        let completed = !store.directory.absent(&format!("{id}.podman-result"))?;
        let (approval, stopped) = if completed {
            let approval = Attempt::prior_completed(&bytes, &plan, boot)?;
            let stopped = SealedStop::open(store, &plan, &approval, &marker, &bytes)?;
            (approval, Some(stopped))
        } else {
            (Attempt::prior(&bytes, &plan, boot)?, None)
        };
        let acquisition = approval
            .acquisition
            .map(|digest| {
                StoppedEvidence::pin(&store.directory, &plan, approval.persistent)
                    .map(|evidence| (evidence, digest))
            })
            .transpose()?;
        let baseline = store.completed(&format!("{id}.podman"))?;
        let approved = store::read(&baseline, MAX_BASELINE)?;
        let anchor = anchors.private(ANCHOR, OFlags::RDONLY)?;
        let token = store::read(&anchor, 32)?;
        if token.len() != 32 || token == [0; 32] {
            return Err(Error::Restore);
        }
        Ok(Self {
            store,
            marker,
            bytes,
            persistent: approval.persistent,
            acquisition,
            stopped,
            label: approval.label,
            enrollment,
            assignment,
            digest,
            plan,
            baseline,
            approved,
            anchors,
            anchor,
            token,
        })
    }

    fn recheck(&self, transient: &RestoreDirectory) -> Result<(), Error> {
        let id = &self.plan.container_id;
        self.store
            .recheck(&lease::marker(id), &self.marker, 4096, &self.bytes)?;
        self.store.recheck(
            &self.store.assignment,
            &self.enrollment,
            store::MAX_ASSIGNMENT,
            &self.assignment,
        )?;
        self.store.recheck(
            &format!("{id}.podman"),
            &self.baseline,
            MAX_BASELINE,
            &self.approved,
        )?;
        let anchor = self.anchors.private(ANCHOR, OFlags::RDONLY)?;
        if !self.anchors.absent(&format!(".{ANCHOR}.pending"))?
            || store::identity(&anchor)? != store::identity(&self.anchor)?
            || store::read(&anchor, 32)? != self.token
        {
            return Err(Error::Restore);
        }
        let directory = &self.store.directory;
        if !directory.absent(&format!("{id}.json"))?
            || !directory.absent(&format!(".{id}.json.pending"))?
        {
            return Err(Error::Pending);
        }
        if let Some(stopped) = &self.stopped {
            stopped.recheck(self.store, &self.plan, &self.label)?;
        } else if !directory.absent(&format!("{id}.podman-result"))?
            || !directory.absent(&format!(".{id}.podman-result.pending"))?
        {
            return Err(Error::Pending);
        }
        for phase in ["armed", "created", "started"] {
            if !transient.absent(&format!(".{id}.{phase}.pending"))? {
                return Err(Error::Pending);
            }
        }
        Journal::new(transient, id).require(0)?;
        if matches!(self.plan.guard_profile, GuardProfile::Redundant) {
            Journal::for_attempt(transient, &self.plan, &self.label).require(0)?;
        }
        if let Some((evidence, digest)) = &self.acquisition {
            if evidence.binding(directory)? != *digest {
                return Err(Error::ImageProvenance);
            }
            let repository = self
                .plan
                .image_repository
                .as_ref()
                .ok_or(Error::ImageProvenance)?;
            palladium_firewall_guard::verify_confirmed_image_rule(repository, &self.plan.rule)
                .map_err(|_| Error::ImagePolicy)?;
        }
        Ok(())
    }

    fn install<T>(
        &self,
        transient: &RestoreDirectory,
        boot: &str,
        binding: impl Fn() -> Result<Approval, Error>,
        inspect: impl Fn() -> Result<StoppedObservation, Error>,
        attach: impl FnOnce() -> Result<(), Error>,
        admit: impl FnOnce() -> Result<T, Error>,
    ) -> Result<(), Error> {
        let staged = Staged::lock(transient, &self.plan.container_id, boot, &self.assignment)?;
        self.recheck(transient)?;
        let current = binding()?;
        if current.persistent != self.persistent {
            return Err(Error::Restore);
        }
        staged.install(
            || {
                if binding()? != current {
                    return Err(Error::Restore);
                }
                self.recheck(transient)
            },
            || {
                let observed = inspect()?;
                if let Some(stopped) = &self.stopped {
                    return stopped.compare(&observed);
                }
                if snapshot_bytes(self.digest, &self.token, observed.fingerprint)? != self.approved
                {
                    return Err(Error::Restore);
                }
                Ok(())
            },
            attach,
            admit,
        )
    }
}

pub(crate) fn recover(id: &str, boot: &str) -> Result<(), Error> {
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let anchors = anchors()?;
    let prior = Prior::open(&store, &anchors, id, boot)?;
    let transient = RestoreDirectory::open(store::ROOT)?;
    let guard = prior.plan.guard()?;
    let socket = prior.plan.engine.endpoint()?;
    prior.install(
        &transient,
        boot,
        || observe(&prior.plan, prior.digest),
        || {
            inspect_stopped(
                &prior.plan,
                &socket,
                prior.stopped.as_ref().map(|stopped| &stopped.completion),
                |local, remote| {
                    if let Some((evidence, _)) = &prior.acquisition {
                        evidence.verify_runtime(&socket, local, remote)?;
                    }
                    Ok(())
                },
            )
        },
        || Ok(guard.install()?),
        || {
            let admission = guard.admit()?;
            socket.recheck()?;
            Ok(admission)
        },
    )?;
    let message = if prior.stopped.is_some() {
        "guard_installed The reconciled Podman workload remains stopped. Starts remain inhibited."
    } else {
        "guard_installed The Podman attempt remains unresolved. Starts remain inhibited."
    };
    writeln!(io::stdout().lock(), "{message}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;

    use serde_json::json;

    use super::*;
    use crate::linux::restore::podman::launch::proof::tests::fixture_record;
    use crate::linux::restore::podman::tests::assignment;
    use crate::linux::restore::podman::{Source, measure};
    use crate::linux::restore::record::boot_id;
    use crate::linux::restore::tests::TestDirectory;

    struct Setup {
        root: TestDirectory,
        transient: TestDirectory,
        anchors: TestDirectory,
        store: IntentStore,
        id: String,
        marker: Vec<u8>,
        boot: String,
    }

    fn approval(original: u8, live: u8) -> Result<Approval, Error> {
        Ok(
            serde_json::from_value(json!({"persistent":vec![original;32],"live":vec![live;32]}))
                .unwrap(),
        )
    }

    fn observation(byte: u8) -> StoppedObservation {
        StoppedObservation {
            fingerprint: [byte; 32],
            restart_base: None,
            finished_at: None,
        }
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
            let boot = boot_id().unwrap();
            let mut previous = boot.clone();
            previous.replace_range(0..1, if boot.starts_with('0') { "1" } else { "0" });
            let plan = store::parse_assignment(&id, &bytes).unwrap().0;
            let marker = fixture_record(&plan, &store.lock, &previous);
            store
                .directory
                .publish(&lease::marker(&id), &marker, || Ok(()))
                .unwrap();
            Self {
                root,
                transient,
                anchors,
                store,
                id,
                marker,
                boot,
            }
        }

        fn check(&self) -> Result<(), Error> {
            let anchors = self.anchors.protected();
            let prior = Prior::open(&self.store, &anchors, &self.id, &self.boot)?;
            prior.install(
                &self.transient.protected(),
                &self.boot,
                || approval(1, 9),
                || Ok(observation(3)),
                || panic!("unexpected attachment"),
                || -> Result<(), Error> { panic!("unexpected admission") },
            )
        }

        fn inhibited(&self) {
            assert_eq!(
                fs::read(self.root.0.join(lease::marker(&self.id))).unwrap(),
                self.marker
            );
            assert!(Source::open(&self.store, &self.id, &self.anchors.protected()).is_err());
        }
    }

    #[test]
    fn fresh_live_binding_allows_only_empty_guard_and_preserves_marker() {
        let setup = Setup::new();
        let anchors = setup.anchors.protected();
        let prior = Prior::open(&setup.store, &anchors, &setup.id, &setup.boot).unwrap();
        let transient = setup.transient.protected();
        let samples = Cell::new(0);
        let admissions = Cell::new(0);
        prior
            .install(
                &transient,
                &setup.boot,
                || approval(1, 9),
                || {
                    samples.set(samples.get() + 1);
                    Ok(observation(3))
                },
                || {
                    assert_eq!(samples.get(), 1);
                    assert!(IntentStore::existing(setup.root.protected(), &setup.id).is_err());
                    let locked =
                        transient.private(&format!("{}.json", setup.id), OFlags::RDONLY)?;
                    assert!(locked.try_lock().is_err());
                    Ok(())
                },
                || {
                    assert_eq!(samples.get(), 2);
                    admissions.set(admissions.get() + 1);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(admissions.get(), 1);
        assert_eq!(fs::read_dir(&setup.transient.0).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&setup.root.0).unwrap().count(), 4);
        setup.inhibited();
    }

    #[test]
    fn refuses_completed_or_pending_result_and_every_phase() {
        let setup = Setup::new();
        let transient = setup.transient.protected();
        for phase in [
            "podman-result",
            "armed",
            "created",
            "started",
            "podman-client",
            "podman-create",
            "podman-created",
            "podman-start",
            "podman-started",
            "podman-delete",
        ] {
            let directory = if phase == "podman-result" {
                &setup.store.directory
            } else {
                &transient
            };
            let name = format!("{}.{phase}", setup.id);
            for path in [format!(".{name}.pending"), name] {
                directory.publish(&path, b"conflict", || Ok(())).unwrap();
                assert!(setup.check().is_err());
                setup.inhibited();
                directory.remove(&path).unwrap();
            }
        }
        fs::write(
            setup.transient.0.join(format!("{}.json", setup.id)),
            b"changed",
        )
        .unwrap();
        assert!(setup.check().is_err());
        setup.inhibited();
    }

    #[test]
    fn refuses_pending_inputs_and_locked_stage_before_attach() {
        let setup = Setup::new();
        let transient = setup.transient.protected();
        let anchors = setup.anchors.protected();
        for (dir, name) in [
            (&anchors, format!(".{ANCHOR}.pending")),
            (
                &setup.store.directory,
                format!(".{}.attempt.pending", setup.id),
            ),
            (
                &setup.store.directory,
                format!(".{}.assignment.pending", setup.id),
            ),
            (
                &setup.store.directory,
                format!(".{}.podman.pending", setup.id),
            ),
            (&transient, format!(".{}.json.pending", setup.id)),
        ] {
            dir.publish(&name, b"pending", || Ok(())).unwrap();
            assert!(setup.check().is_err());
            dir.remove(&name).unwrap();
        }
        let held = transient
            .private(&format!("{}.json", setup.id), OFlags::RDONLY)
            .unwrap();
        held.try_lock().unwrap();
        assert!(setup.check().is_err());
        setup.inhibited();
    }

    #[test]
    fn rejects_drift_before_or_after_attach_without_reissuing() {
        for changed in ["persistent", "live", "metadata", "marker", "admit"] {
            let setup = Setup::new();
            let anchors = setup.anchors.protected();
            let prior = Prior::open(&setup.store, &anchors, &setup.id, &setup.boot).unwrap();
            let attached = Cell::new(false);
            let result = prior.install(
                &setup.transient.protected(),
                &setup.boot,
                || {
                    approval(
                        if changed == "persistent" { 2 } else { 1 },
                        if changed == "live" && attached.get() {
                            8
                        } else {
                            9
                        },
                    )
                },
                || {
                    Ok(if changed == "metadata" && attached.get() {
                        observation(4)
                    } else {
                        observation(3)
                    })
                },
                || {
                    attached.set(true);
                    if changed == "marker" {
                        let name = lease::marker(&setup.id);
                        setup.store.directory.remove(&name)?;
                        setup
                            .store
                            .directory
                            .publish(&name, &setup.marker, || Ok(()))?;
                    }
                    Ok(())
                },
                || {
                    if changed == "admit" {
                        Err(Error::Approval)
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(result.is_err());
            assert_eq!(attached.get(), changed != "persistent");
            setup.inhibited();
        }
    }
}
