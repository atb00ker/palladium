//! Same-boot reconciliation of the debug fixture and its explicit pending-start abort.
use std::io::{self, Write};
use std::time::{Duration, Instant};

use palladium_firewall_guard::{Admission, Guard};
use palladium_firewall_inventory::PodmanObservation;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::io::Errno;
use rustix::process::{Signal, pidfd_send_signal};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::linux::Error;
use crate::linux::managed::barrier::{Barrier, PermitRecord};
use crate::linux::managed::podman::start;
use crate::linux::managed::podman::transport::TransportApproval;
use crate::linux::managed::require;
use crate::linux::store::Plan;

pub(super) enum Operation {
    Inspect { transport: bool },
    AbortPending,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    version: u8,
    kind: String,
    container_id: String,
    approval_sha256: [u8; 32],
    init: [u64; 3],
}

fn permit_init(bytes: &[u8], subject: &str, approval: [u8; 32]) -> Result<[u64; 3], Error> {
    require(bytes.first() == Some(&b'{'))?;
    let permit: Permit = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
    require(
        permit.version == 1
            && permit.kind == "podman-start-permit"
            && permit.container_id == subject
            && permit.approval_sha256 == approval
            && (2..=i32::MAX as u64).contains(&permit.init[0])
            && permit.init[1..].iter().all(|inode| *inode != 0),
    )?;
    Ok(permit.init)
}

pub(super) struct Observation<'a> {
    pub(super) plan: &'a Plan,
    pub(super) observed: &'a PodmanObservation<'a>,
    pub(super) barrier: &'a Barrier,
    pub(super) guard: &'a Guard,
    pub(super) evidence: [u8; 32],
    pub(super) created: &'a str,
    pub(super) manifest: &'a str,
    pub(super) reservation: Option<(&'a str, [u64; 2])>,
}

impl Observation<'_> {
    pub(super) async fn run(
        &self,
        operation: Operation,
        verify_sources: impl Fn() -> Result<(), Error>,
        current: impl Fn() -> Result<(), Error>,
        check_transport: impl FnOnce(TransportApproval) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let uid = self.plan.owner_uid;
        let subject = &self.plan.container_id;
        let (approved, helper) = start::approval(uid, self.evidence, self.reservation.is_some())?;
        let probe = self.barrier.callback_probe()?;
        let attempt = self.barrier.guarded_start()?;
        let (file, bytes) = attempt.previous()?;
        require(bytes == start::attempt_bytes(uid, subject, approved.digest()).as_bytes())?;
        let permit = self.barrier.read_start_permit()?;
        let parent = self.observed.parent();
        let admission = self.guard.observe_rootless_podman_guard(parent)?;
        let recheck = || {
            verify_sources()?;
            approved.check()?;
            probe.fresh()?;
            attempt.verify(&file, &bytes)?;
            self.barrier.check_start_permit(&permit)?;
            self.guard
                .recheck_observed_podman_guard(&admission, parent)?;
            Ok::<(), Error>(())
        };
        recheck()?;
        if matches!(operation, Operation::AbortPending) {
            let PermitRecord::Pending(_, bytes) = &permit else {
                return Err(Error::Approval);
            };
            let init = permit_init(bytes, subject, approved.digest())?;
            return self
                .abort_pending(&admission, init, bytes, recheck, current)
                .await;
        }
        let result = match &permit {
            PermitRecord::Absent => "No permit recorded. Start remains inhibited.",
            PermitRecord::Pending(_, bytes) => {
                let init = permit_init(bytes, subject, approved.digest())?;
                if self.pin_waiting_init(&admission, init).await.is_ok() {
                    "Observed the exact guarded init before start. The permit remains unpublished."
                } else {
                    "The permit was not published. The init could not be verified."
                }
            }
            PermitRecord::Published(_, bytes) => {
                permit_init(bytes, subject, approved.digest())?;
                if self
                    .observed
                    .verify_fixture_exit(subject, self.created, self.manifest, self.reservation)
                    .await
                    .is_ok()
                    && self
                        .guard
                        .recheck_pinned_admission(&admission, parent)
                        .is_ok()
                {
                    "Observed a clean exit of the original guarded fixture."
                } else {
                    "The permit was published. The outcome remains unresolved. Start remains inhibited."
                }
            }
        };
        let transport = if matches!(operation, Operation::Inspect { transport: true }) {
            Some(match helper.map(check_transport) {
                Some(Ok(())) => "Observed the original supervised network helper and TAP.",
                Some(Err(_)) => {
                    "The original supervised network helper or TAP could not be verified."
                }
                None => "The original approval has no retained network transport.",
            })
        } else {
            None
        };
        recheck()?;
        let mut output = io::stdout().lock();
        writeln!(output, "{result}")?;
        if let Some(transport) = transport {
            writeln!(output, "{transport}")?;
        }
        Ok(())
    }

    async fn verify_never_started(&self, init: [u64; 3]) -> Result<(), Error> {
        let pid = u32::try_from(init[0]).map_err(|_| Error::Approval)?;
        self.observed
            .verify_fixture_not_started(
                &self.plan.container_id,
                self.created,
                self.manifest,
                pid,
                self.reservation,
            )
            .await?;
        Ok(())
    }

    async fn pin_waiting_init(
        &self,
        admission: &Admission,
        init: [u64; 3],
    ) -> Result<OwnedFd, Error> {
        let live = self
            .plan
            .verify_retained_podman_init(init, self.reservation.map(|(_, identity)| identity))?;
        self.guard
            .recheck_rootless_podman_init(admission, self.observed.parent(), init[2])?;
        self.verify_never_started(init).await?;
        self.check_waiting_task(admission, init, &live)?;
        Ok(live)
    }

    fn check_waiting_task(
        &self,
        admission: &Admission,
        init: [u64; 3],
        live: &OwnedFd,
    ) -> Result<(), Error> {
        let _ = self
            .plan
            .verify_retained_podman_init(init, self.reservation.map(|(_, identity)| identity))?;
        self.guard
            .recheck_rootless_podman_init(admission, self.observed.parent(), init[2])?;
        require(
            poll(
                &mut [PollFd::new(live, PollFlags::IN)],
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )? == 0,
        )
    }

    async fn abort_pending(
        &self,
        admission: &Admission,
        init: [u64; 3],
        pending: &[u8],
        recheck: impl Fn() -> Result<(), Error>,
        current: impl Fn() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let marker = self.barrier.pending_start_abort()?;
        marker.fresh()?;
        let live = self.pin_waiting_init(admission, init).await?;
        let pending_sha256: [u8; 32] = Sha256::digest(pending).into();
        let bytes = json!({
            "version": 1,
            "kind": "podman-pending-start-abort",
            "container_id": self.plan.container_id,
            "pending_permit_sha256": pending_sha256,
            "init": init,
        })
        .to_string();
        // An interruption after publication leaves a terminal record even if
        // the signal was never sent. The command must not retry it.
        let held = marker.persist_checked(bytes.as_bytes(), &recheck)?;
        self.verify_never_started(init).await?;
        recheck()?;
        marker.verify(&held, bytes.as_bytes())?;
        signal_if_current(
            || self.check_waiting_task(admission, init, &live),
            current,
            || Ok(pidfd_send_signal(&live, Signal::KILL)?),
        )?;
        wait_for_exit(&live)?;

        let parent = self.observed.parent();
        let deadline = Instant::now() + Duration::from_secs(2);
        let empty = loop {
            match self.guard.recheck_pinned_admission(admission, parent) {
                Ok(()) => break true,
                Err(palladium_firewall_guard::Error::Occupied) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(palladium_firewall_guard::Error::Occupied) => break false,
                Err(error) => return Err(error.into()),
            }
        };
        recheck()?;
        marker.verify(&held, bytes.as_bytes())?;
        let result = if empty {
            "The guarded init exited. Its parent cgroup is empty. Start remains inhibited."
        } else {
            "The guarded init exited. Its parent cgroup is still occupied. Start remains inhibited."
        };
        writeln!(io::stdout().lock(), "{result}")?;
        Ok(())
    }
}

fn signal_if_current(
    verify_task: impl FnOnce() -> Result<(), Error>,
    verify_deadline: impl FnOnce() -> Result<(), Error>,
    signal: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    verify_task()?;
    // The synchronous kernel checks can use up the remaining approval time.
    verify_deadline()?;
    signal()
}

fn wait_for_exit(live: &OwnedFd) -> Result<(), Error> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut watched = [PollFd::new(live, PollFlags::IN)];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        let timeout = Timespec::try_from(remaining).map_err(|_| Error::Approval)?;
        match poll(&mut watched, Some(&timeout)) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::TimedOut).into()),
            Ok(_) => {
                let events = watched[0].revents();
                return require(
                    events.contains(PollFlags::IN)
                        && (events - (PollFlags::IN | PollFlags::HUP)).is_empty(),
                );
            }
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde_json::json;

    use super::*;

    #[test]
    fn permit_requires_the_exact_fixture_and_live_process_tuple_shape() {
        let digest = [3; 32];
        let mut row = json!({
            "version": 1, "kind": "podman-start-permit", "container_id": "fixture",
            "approval_sha256": digest, "init": [42, 60, 90],
        });
        let parse =
            |row: &serde_json::Value| permit_init(row.to_string().as_bytes(), "fixture", digest);
        assert_eq!(parse(&row).unwrap(), [42, 60, 90]);
        row["approval_sha256"][0] = json!(4);
        assert!(parse(&row).is_err());
        row["approval_sha256"][0] = json!(3);
        row["init"][0] = json!(1);
        assert!(parse(&row).is_err());
        row["init"] = json!([42, 60, 0]);
        assert!(parse(&row).is_err());
    }

    #[test]
    fn approval_expiring_during_the_final_task_check_prevents_the_signal() {
        let current = Cell::new(true);
        let signalled = Cell::new(false);
        let result = signal_if_current(
            || {
                current.set(false);
                Ok(())
            },
            || require(current.get()),
            || {
                signalled.set(true);
                Ok(())
            },
        );
        assert!(matches!(result, Err(Error::Approval)));
        assert!(!signalled.get());
    }
}
