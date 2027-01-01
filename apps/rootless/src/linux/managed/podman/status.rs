//! Same-boot reconciliation of the debug fixture. It never changes the workload.
use std::io::{self, Write};

use palladium_firewall_guard::Guard;
use palladium_firewall_inventory::PodmanObservation;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::Deserialize;

use crate::linux::Error;
use crate::linux::managed::barrier::{Barrier, PermitRecord};
use crate::linux::managed::podman::start;
use crate::linux::managed::require;
use crate::linux::store::Plan;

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
}

impl Observation<'_> {
    pub(super) async fn run(
        &self,
        verify_sources: impl Fn() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let uid = self.plan.owner_uid;
        let subject = &self.plan.container_id;
        let approved = start::approval(uid, self.evidence)?;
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
        let result = match &permit {
            PermitRecord::Absent => "No permit recorded. Start remains inhibited.",
            PermitRecord::Pending(_, bytes) => {
                let init = permit_init(bytes, subject, approved.digest())?;
                let checked = async {
                    let live = self.plan.verify_retained_podman_init(init)?;
                    self.guard
                        .recheck_rootless_podman_init(&admission, parent, init[2])?;
                    let pid = u32::try_from(init[0]).map_err(|_| Error::Approval)?;
                    self.observed
                        .verify_fixture_not_started(subject, self.created, self.manifest, pid)
                        .await?;
                    let _ = self.plan.verify_retained_podman_init(init)?;
                    self.guard
                        .recheck_rootless_podman_init(&admission, parent, init[2])?;
                    let mut watched = [PollFd::new(&live, PollFlags::IN)];
                    require(
                        poll(
                            &mut watched,
                            Some(&Timespec {
                                tv_sec: 0,
                                tv_nsec: 0,
                            }),
                        )? == 0,
                    )
                };
                if checked.await.is_ok() {
                    "Observed the exact guarded init before start. The permit remains unpublished."
                } else {
                    "The permit was not published. The init could not be verified."
                }
            }
            PermitRecord::Published(_, bytes) => {
                permit_init(bytes, subject, approved.digest())?;
                if self
                    .observed
                    .verify_fixture_exit(subject, self.created, self.manifest)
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
        recheck()?;
        writeln!(io::stdout().lock(), "{result}")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
}
