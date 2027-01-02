use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use palladium_firewall_guard::Guard;
use rustix::net::{SocketFlags, accept_with};

use crate::linux::incarnation::{self, Broker, Generation};
use crate::linux::peer::{self, Peer};
use crate::linux::protocol::{Channel, Frame, Reply, State};
use crate::linux::store::{Assignment, Plan, Prepared};
use crate::linux::{Engine, Error, ROOT, WRAPPER, owner};

pub(super) const INVENTORY: &str = "/usr/bin/palladium-inventory";

pub(super) fn host_root(uid: u32) -> Result<(), Error> {
    let uid_map = fs::read_to_string("/proc/self/uid_map")?;
    if !owner(uid)
        || !rustix::process::getuid().is_root()
        || !rustix::process::geteuid().is_root()
        || !uid_map.split_whitespace().eq(["0", "0", "4294967295"])
    {
        return Err(Error::Approval);
    }
    if !peer::trusted(ROOT)?.is_dir() || !peer::trusted(WRAPPER)?.is_file() {
        return Err(Error::Approval);
    }
    Ok(())
}

pub(crate) fn admin(action: &str, uid: u32, id: &str) -> Result<(), Error> {
    host_root(uid)?;
    let assignment = Assignment::open(uid, id)?;
    let guard = assignment.plan.guard()?;
    match action {
        "install" => Ok(guard.install()?),
        "arm" => {
            let broker = incarnation::active(uid)?;
            let endpoint = assignment.plan.endpoint()?;
            assignment.plan.verify_image_repository()?;
            let _reservation = guard.admit()?;
            if incarnation::active(uid)? != broker || assignment.plan.endpoint()? != endpoint {
                return Err(Error::Approval);
            }
            assignment.recheck()?;
            assignment.arm(broker, endpoint)
        }
        "disarm" => assignment.disarm(),
        "retire" => {
            assignment.require_idle()?;
            Ok(guard.retire()?)
        }
        _ => Err(Error::Operation),
    }
}

pub(crate) fn recover(uid: u32, id: &str, instance: &str) -> Result<(), Error> {
    host_root(uid)?;
    let assignment = Assignment::open(uid, id)?;
    let broker = incarnation::active(uid)?;
    let endpoint = assignment.plan.endpoint()?;
    verify_stopped(&assignment.plan, instance)?;
    let _reservation = assignment.plan.guard()?.admit()?;
    if incarnation::active(uid)? != broker || assignment.plan.endpoint()? != endpoint {
        return Err(Error::Approval);
    }
    assignment.discard_obsolete(broker)
}

pub(super) fn verify_stopped(plan: &Plan, instance: &str) -> Result<(), Error> {
    if !peer::trusted(INVENTORY)?.is_file() {
        return Err(Error::RecoveryBinding);
    }
    let engine = match plan.engine {
        Engine::Docker => "docker",
        Engine::Podman => "podman",
    };
    let status = Command::new(INVENTORY)
        .env_clear()
        .current_dir("/")
        .args([
            "--verify-rootless-stopped-binding",
            engine,
            &plan.owner_uid.to_string(),
            instance,
            &plan.target.id,
            &plan.container_id,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(Error::RecoveryBinding);
    }
    Ok(())
}

pub(crate) fn serve(uid: u32) -> Result<(), Error> {
    host_root(uid)?;
    let broker = Broker::bind(uid)?;
    loop {
        let connection = accept_with(&broker.listener, SocketFlags::CLOEXEC)?;
        broker.check()?;
        let result = Channel::open(connection).and_then(|channel| {
            // The root-only arm readback uses SO_PEERCRED and sends no frames.
            if channel.credential.uid.is_root() {
                return Ok(());
            }
            handle(&channel, uid, broker.generation())
        });
        if let Err(error) = result {
            let _ = writeln!(std::io::stderr().lock(), "Palladium admission: {error}");
        }
    }
}

fn handle(channel: &Channel, uid: u32, broker: Generation) -> Result<(), Error> {
    let peer = Peer::new(channel, uid).map_err(|error| error.resource("wrapper process"))?;
    match channel
        .receive()
        .map_err(|error| error.resource("admission request"))?
    {
        Frame::Create { id, bundle } => {
            create(channel, &peer, Assignment::open(uid, &id)?, &bundle, broker)
        }
        Frame::Start { state } => start(
            channel,
            &peer,
            Assignment::open(uid, &state.id)?,
            &state,
            broker,
        ),
        Frame::Created { .. } => Err(Error::Operation),
    }
}

fn verify_guard(engine: Engine, guard: &Guard, prepared: &Prepared) -> Result<(), Error> {
    match engine {
        Engine::Docker => guard.verify_rootless_docker(prepared.process[2])?,
        Engine::Podman => guard.verify_rootless_podman(prepared.process[2])?,
    }
    Ok(())
}

fn create(
    channel: &Channel,
    peer: &Peer,
    assignment: Assignment,
    bundle: &str,
    broker: Generation,
) -> Result<(), Error> {
    let plan = &assignment.plan;
    let mut ticket = assignment
        .consume("armed", broker)
        .map_err(|error| error.resource("armed permit"))?;
    if ticket.prepared.is_some() {
        return Err(Error::Approval);
    }
    let (_, original) = plan
        .config(peer, bundle, ticket.endpoint.as_ref())
        .map_err(|error| error.resource("pre-create validation"))?;
    let guard = plan.guard()?;
    let permit = guard.admit()?;
    plan.verify_confirmed_image_rule()?;
    peer.check()?;
    ticket.check(&assignment, broker)?;
    channel.send(&Reply::Create)?;
    let Frame::Created { state } = channel
        .receive()
        .map_err(|error| error.resource("created response"))?
    else {
        return Err(Error::Operation);
    };
    if state.bundle != bundle {
        return Err(Error::Placement("created OCI bundle"));
    }
    let (document, current) = plan
        .config(peer, bundle, ticket.endpoint.as_ref())
        .map_err(|error| error.resource("post-create validation"))?;
    if current != original {
        return Err(Error::Isolation);
    }
    let prepared = plan
        .prepared(peer, &state, &document, current)
        .map_err(|error| error.resource("created placement"))?;
    match plan.engine {
        Engine::Docker => {
            drop(permit);
            guard.verify_rootless_docker(prepared.process[2])?;
        }
        Engine::Podman => guard.recheck_rootless_podman_created(&permit, prepared.process[2])?,
    }
    ticket.prepared = Some(prepared);
    peer.check()?;
    ticket.check(&assignment, broker)?;
    assignment
        .save("created", &ticket)
        .map_err(|error| error.resource("created permit"))?;
    channel.send(&Reply::Created)
}

fn start(
    channel: &Channel,
    peer: &Peer,
    assignment: Assignment,
    state: &State,
    broker: Generation,
) -> Result<(), Error> {
    let plan = &assignment.plan;
    // Remove the one-use permit before any approval can reach the wrapper.
    let ticket = assignment.consume("created", broker)?;
    let (document, digest) = plan.config(peer, &state.bundle, ticket.endpoint.as_ref())?;
    let prepared = plan.prepared(peer, state, &document, digest)?;
    ticket
        .prepared
        .as_ref()
        .ok_or(Error::Placement("missing created placement"))?
        .verify(&prepared)?;
    verify_guard(plan.engine, &plan.guard()?, &prepared)?;
    plan.verify_confirmed_image_rule()?;
    peer.check()?;
    ticket.check(&assignment, broker)?;
    channel.send(&Reply::Go)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_barrier_requires_the_prepared_cgroup_inode() {
        let plan: Plan = serde_json::from_value(serde_json::json!({
            "engine": "docker", "owner_uid": 1000, "home": "/home/fixture",
            "target": {"kind": "container", "id": "a".repeat(64)},
            "container_id": "b".repeat(64), "nonce": vec![3; 16], "generation": 1,
            "rule": {"mode": "block", "sites": []},
        }))
        .unwrap();
        let prepared = Prepared {
            bundle: "/bundle".into(),
            config: [1; 32],
            process: [123, 456, 0],
            executable: Some([1; 2]),
            netns: [1; 2],
            mountns: [1; 2],
            userns: [1; 2],
        };
        assert!(matches!(
            verify_guard(plan.engine, &plan.guard().unwrap(), &prepared),
            Err(Error::Guard(
                palladium_firewall_guard::Error::InvalidIdentity
            ))
        ));
    }
}
