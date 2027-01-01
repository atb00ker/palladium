//! One debug-only launch of the stopped fixture with the existing guard.
use hyper::StatusCode;
use palladium_firewall_guard::{Admission, Guard};
use palladium_firewall_inventory::{
    PODMAN_EGRESS_FIXTURE, PODMAN_FIXTURE_COMMAND, PodmanObservation, PodmanSetup,
};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tokio::task::JoinSet;

use crate::linux::managed::podman::{probe, sources::Held};
use crate::linux::managed::{MANAGED, PLANS, barrier::Barrier, require};
use crate::linux::peer::Peer;
use crate::linux::protocol::{Channel, Frame, Reply};
use crate::linux::store::Plan;
use crate::linux::{Error, ROOT};

pub(in crate::linux) fn start_path(uid: u32) -> String {
    format!("{ROOT}/{uid}.podman-start.sock")
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::linux) struct ManagedStart<T> {
    pub(in crate::linux) managed_start: T,
}

const START_OPERATION: &str = if PODMAN_EGRESS_FIXTURE {
    "podman-guarded-egress-once"
} else {
    "podman-guarded-start-once"
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    version: u8,
    operation: String,
    evidence_sha256: [u8; 32],
}

fn check_approval(bytes: &[u8], evidence: [u8; 32]) -> Result<(), Error> {
    require(bytes.first() == Some(&b'{'))?;
    let approval: Approval = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
    require(
        approval.version == 1
            && approval.operation == START_OPERATION
            && approval.evidence_sha256 == evidence,
    )
}

pub(super) fn approval(uid: u32, evidence: [u8; 32]) -> Result<Held, Error> {
    let file = Held::pin(format!("{PLANS}/{uid}.podman-start.json"), 4096)?;
    check_approval(file.bytes(), evidence)?;
    Ok(file)
}

pub(super) fn attempt_bytes(uid: u32, subject: &str, approval: [u8; 32]) -> String {
    json!({
        "version": 1, "kind": "podman-guarded-start", "inhibited": true,
        "owner_uid": uid, "container_id": subject, "approval_sha256": approval,
    })
    .to_string()
}

fn fixture_command(document: &Value) -> Result<(), Error> {
    require(document["process"]["args"] == json!(PODMAN_FIXTURE_COMMAND))
}

fn reply(channel: &Channel, frame: Reply) -> Result<(), Error> {
    channel.send(&ManagedStart {
        managed_start: frame,
    })
}

pub(super) struct Trial<'a> {
    pub(super) setup: &'a PodmanSetup,
    pub(super) plan: Plan,
    pub(super) guard: &'a Guard,
    pub(super) admission: &'a Admission,
    pub(super) observed: &'a PodmanObservation<'a>,
    pub(super) barrier: &'a Barrier,
    pub(super) evidence: [u8; 32],
}

impl Trial<'_> {
    pub(super) async fn run(
        &self,
        stream: UnixStream,
        verify_sources: impl Fn() -> Result<(), Error>,
        check_deadline: impl Fn() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let uid = self.setup.uid;
        let subject = &self.plan.container_id;
        let approved = approval(uid, self.evidence)?;
        self.barrier.callback_probe()?.fresh()?;
        let attempt = self.barrier.guarded_start()?;
        let permit = self.barrier.start_permit()?;
        attempt.fresh()?;
        permit.fresh()?;
        let empty = || {
            self.guard
                .recheck_pinned_admission(self.admission, self.observed.parent())?;
            Ok::<(), Error>(())
        };
        let verify = || {
            approved.check()?;
            verify_sources()
        };
        let bytes = attempt_bytes(uid, subject, approved.digest());
        let listener = probe::Listener::open(start_path(uid))?;
        let record = attempt.persist_checked(bytes.as_bytes(), || {
            empty()?;
            verify()
        })?;
        let recheck = || {
            attempt.verify(&record, bytes.as_bytes())?;
            verify()
        };
        empty()?;
        recheck()?;
        let mut request = JoinSet::new();
        request.spawn(probe::dispatch(
            stream,
            subject.clone(),
            StatusCode::NO_CONTENT,
        ));

        let create = listener.accept().await?;
        let creator = Peer::for_wrapper(&create, uid, MANAGED)?;
        probe::check_origin(&creator, self.setup, self.observed, false)?;
        let Frame::Create { id, bundle } = create.receive::<ManagedStart<Frame>>()?.managed_start
        else {
            return Err(Error::Approval);
        };
        require(&id == subject)?;
        let (document, original) = self
            .plan
            .config(&creator, &bundle, None)
            .map_err(|error| error.resource("managed pre-create configuration"))?;
        fixture_command(&document)?;
        empty()?;
        recheck()?;
        probe::check_origin(&creator, self.setup, self.observed, false)?;
        check_deadline()?;
        reply(&create, Reply::Create)?;
        let Frame::Created { state } = create.receive::<ManagedStart<Frame>>()?.managed_start
        else {
            return Err(Error::Approval);
        };
        require(&state.id == subject && state.bundle == bundle)?;
        let pid = i32::try_from(state.pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(Error::Placement("managed init PID"))?;
        let pidfd = pidfd_open(pid, PidfdFlags::empty())?;
        let live = || {
            let mut watched = [PollFd::new(&pidfd, PollFlags::IN)];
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
        let (document, digest) = self.plan.config(&creator, &bundle, None)?;
        require(digest == original)?;
        let prepared = self
            .plan
            .prepared(&creator, &state, &document, digest)
            .map_err(|error| error.resource("managed created placement"))?;
        let check_child = || {
            self.guard.recheck_rootless_podman_init(
                self.admission,
                self.observed.parent(),
                prepared.process[2],
            )?;
            live()
        };
        recheck()?;
        probe::check_origin(&creator, self.setup, self.observed, false)?;
        check_child().map_err(|error| error.resource("managed created guard"))?;
        check_deadline()?;
        reply(&create, Reply::Created)?;
        drop(create);

        let start = listener.accept().await?;
        let starter = Peer::for_wrapper(&start, uid, MANAGED)?;
        probe::check_origin(&starter, self.setup, self.observed, true)?;
        let Frame::Start { state } = start.receive::<ManagedStart<Frame>>()?.managed_start else {
            return Err(Error::Approval);
        };
        require(&state.id == subject && state.bundle == bundle)?;
        let verify_start = || {
            let (document, digest) = self.plan.config(&starter, &bundle, None)?;
            prepared.verify(&self.plan.prepared(&starter, &state, &document, digest)?)?;
            recheck()?;
            probe::check_origin(&starter, self.setup, self.observed, true)?;
            check_child()?;
            check_deadline()
        };
        let permit_bytes = json!({
            "version": 1, "kind": "podman-start-permit", "container_id": subject,
            "approval_sha256": approved.digest(), "init": prepared.process,
        })
        .to_string();
        let consumed = permit
            .persist_checked(permit_bytes.as_bytes(), verify_start)
            .map_err(|error| error.resource("managed start validation"))?;
        permit.verify(&consumed, permit_bytes.as_bytes())?;
        verify_start()?;
        reply(&start, Reply::Go)?;
        drop(start);
        drop(listener);
        request
            .join_next()
            .await
            .ok_or(Error::Closed)?
            .map_err(|_| Error::Closed)??;
        recheck()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_approval_and_fixture_are_exact() {
        let evidence = [17u8; 32];
        let approval = json!({
            "version": 1,
            "operation": START_OPERATION,
            "evidence_sha256": evidence,
        });
        assert!(check_approval(approval.to_string().as_bytes(), evidence).is_ok());
        assert!(check_approval(approval.to_string().as_bytes(), [18; 32]).is_err());
        let positional = json!([1, "podman-guarded-start-once", evidence]);
        assert!(check_approval(positional.to_string().as_bytes(), evidence).is_err());
        assert!(fixture_command(&json!({"process": {"args": PODMAN_FIXTURE_COMMAND}})).is_ok());
        let mut other = approval;
        other["operation"] = if PODMAN_EGRESS_FIXTURE {
            json!("podman-guarded-start-once")
        } else {
            json!("podman-guarded-egress-once")
        };
        assert!(check_approval(other.to_string().as_bytes(), evidence).is_err());
        assert!(fixture_command(&json!({"process": {"args": ["/bin/true", "extra"]}})).is_err());
        assert!(fixture_command(&json!({"process": {"args": ["/bin/false"]}})).is_err());
    }
}
