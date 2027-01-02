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

use crate::linux::isolation::membership;
use crate::linux::managed::podman::{
    launcher::RetainedNamespace,
    probe,
    sources::Held,
    transport::{Transport, TransportApproval},
};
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
    transport: Option<TransportApproval>,
}

fn check_approval(
    bytes: &[u8],
    evidence: [u8; 32],
    retained: bool,
) -> Result<Option<TransportApproval>, Error> {
    require(bytes.first() == Some(&b'{'))?;
    let shape: Value = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
    let approval: Approval = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
    let valid = if retained {
        PODMAN_EGRESS_FIXTURE
            && approval.operation == "podman-guarded-retained-egress-once"
            && shape.get("transport").is_some_and(Value::is_object)
            && approval.transport.is_some()
    } else {
        approval.operation == START_OPERATION && shape.get("transport").is_none()
    };
    require(approval.version == 1 && valid && approval.evidence_sha256 == evidence)?;
    Ok(approval.transport)
}

pub(super) fn approval(
    uid: u32,
    evidence: [u8; 32],
    retained: bool,
) -> Result<(Held, Option<TransportApproval>), Error> {
    let file = Held::pin(format!("{PLANS}/{uid}.podman-start.json"), 4096)?;
    let transport = check_approval(file.bytes(), evidence, retained)?;
    Ok((file, transport))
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
    pub(super) network: Option<&'a RetainedNamespace>,
    pub(super) supervisor: i32,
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
        let (approved, helper) = approval(uid, self.evidence, self.network.is_some())?;
        let transport = if let Some((network, helper)) = self.network.zip(helper) {
            Some(Transport::pin(
                helper,
                self.supervisor,
                self.setup,
                network,
                self.observed.listener_namespaces()?,
            )?)
        } else {
            None
        };
        let check_transport = || {
            if let Some(transport) = &transport {
                transport.check()?;
            }
            Ok::<(), Error>(())
        };
        let check_transport_live = || {
            if let Some(transport) = &transport {
                transport.check_live()?;
            }
            Ok::<(), Error>(())
        };
        let config = |peer: &Peer, bundle: &str| {
            if let Some(network) = self.network {
                use rustix::fs::OFlags;
                let handle = peer.file(network.path(), OFlags::PATH)?;
                require(crate::linux::peer::identity(&handle.metadata()?) == network.identity()?)?;
                self.plan.reserved_config(peer, bundle)
            } else {
                self.plan.config(peer, bundle, None)
            }
        };
        self.barrier.callback_probe()?.fresh()?;
        let attempt = self.barrier.guarded_start()?;
        let permit = self.barrier.start_permit()?;
        attempt.fresh()?;
        permit.fresh()?;
        let empty = || {
            self.guard
                .recheck_pinned_admission(self.admission, self.observed.parent())?;
            if let Some(network) = self.network {
                membership::verify_reserved(network.identity()?, None)?;
            }
            Ok::<(), Error>(())
        };
        let verify = || {
            approved.check()?;
            verify_sources()
        };
        let bytes = attempt_bytes(uid, subject, approved.digest());
        let listener = probe::Listener::open(start_path(uid))?;
        let record = attempt.persist_checked(bytes.as_bytes(), || {
            check_transport()?;
            empty()?;
            verify()?;
            check_transport_live()?;
            check_deadline()
        })?;
        let recheck = || {
            attempt.verify(&record, bytes.as_bytes())?;
            verify()
        };
        check_transport()?;
        empty()?;
        recheck()?;
        check_transport_live()?;
        check_deadline()?;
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
        let (document, original) = config(&creator, &bundle)
            .map_err(|error| error.resource("managed pre-create configuration"))?;
        fixture_command(&document)?;
        check_transport()?;
        empty()?;
        recheck()?;
        probe::check_origin(&creator, self.setup, self.observed, false)?;
        check_transport_live()?;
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
        let (document, digest) = config(&creator, &bundle)?;
        require(digest == original)?;
        let prepared = self
            .plan
            .prepared(&creator, &state, &document, digest)
            .map_err(|error| error.resource("managed created placement"))?;
        let check_child = || {
            if let Some(network) = self.network {
                require(prepared.netns == network.identity()?)?;
                membership::verify_reserved(prepared.netns, Some(state.pid))?;
            }
            self.guard.recheck_rootless_podman_init(
                self.admission,
                self.observed.parent(),
                prepared.process[2],
            )?;
            live()
        };
        check_transport()?;
        recheck()?;
        probe::check_origin(&creator, self.setup, self.observed, false)?;
        check_child().map_err(|error| error.resource("managed created guard"))?;
        check_transport_live()?;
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
            check_transport()?;
            let (document, digest) = config(&starter, &bundle)?;
            prepared.verify(&self.plan.prepared(&starter, &state, &document, digest)?)?;
            recheck()?;
            probe::check_origin(&starter, self.setup, self.observed, true)?;
            check_child()?;
            check_transport_live()?;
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
    fn retained_launch_requires_separate_transport_approval() {
        let evidence = [17u8; 32];
        let request = json!({
            "version": 1,
            "operation": "podman-guarded-retained-egress-once",
            "evidence_sha256": evidence,
            "transport": {"pid": 41, "pidfd": 7, "tap_fd": 5},
        });
        let parse = |request: &Value, retained| {
            check_approval(request.to_string().as_bytes(), evidence, retained)
        };
        assert_eq!(parse(&request, true).is_ok(), PODMAN_EGRESS_FIXTURE);
        assert!(parse(&request, false).is_err());
        for invalid in [
            json!(null),
            json!([41, 7, 5]),
            json!({"pid": 41, "pidfd": 7}),
        ] {
            let mut wrong = request.clone();
            wrong["transport"] = invalid;
            assert!(parse(&wrong, true).is_err());
        }
    }

    #[test]
    fn launch_approval_and_fixture_are_exact() {
        let evidence = [17u8; 32];
        let approval = json!({
            "version": 1,
            "operation": START_OPERATION,
            "evidence_sha256": evidence,
        });
        assert!(check_approval(approval.to_string().as_bytes(), evidence, false).is_ok());
        assert!(check_approval(approval.to_string().as_bytes(), [18; 32], false).is_err());
        let positional = json!([1, "podman-guarded-start-once", evidence]);
        assert!(check_approval(positional.to_string().as_bytes(), evidence, false).is_err());
        assert!(fixture_command(&json!({"process": {"args": PODMAN_FIXTURE_COMMAND}})).is_ok());
        let mut other = approval;
        other["operation"] = if PODMAN_EGRESS_FIXTURE {
            json!("podman-guarded-start-once")
        } else {
            json!("podman-guarded-egress-once")
        };
        assert!(check_approval(other.to_string().as_bytes(), evidence, false).is_err());
        assert!(fixture_command(&json!({"process": {"args": ["/bin/true", "extra"]}})).is_err());
        assert!(fixture_command(&json!({"process": {"args": ["/bin/false"]}})).is_err());
    }
}
