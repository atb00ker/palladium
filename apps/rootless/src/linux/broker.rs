use std::fs;
use std::io::Write;

use rustix::net::{SocketFlags, accept_with};

use crate::linux::incarnation::{self, Broker, Generation};
use crate::linux::peer::{self, Peer};
use crate::linux::protocol::{Channel, Frame, Reply, State};
use crate::linux::store::Assignment;
use crate::linux::{Error, ROOT, WRAPPER, owner};

fn host_root(uid: u32) -> Result<(), Error> {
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
            let _reservation = guard.admit()?;
            assignment.arm(incarnation::active(uid)?)
        }
        "disarm" => assignment.disarm(),
        "retire" => {
            assignment.require_idle()?;
            Ok(guard.retire()?)
        }
        _ => Err(Error::Operation),
    }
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
        return Err(Error::Placement);
    }
    let (document, current) = plan
        .config(peer, bundle, ticket.endpoint.as_ref())
        .map_err(|error| error.resource("post-create validation"))?;
    if current != original {
        return Err(Error::Isolation);
    }
    ticket.prepared = Some(
        plan.prepared(peer, &state, &document, current)
            .map_err(|error| error.resource("created placement"))?,
    );
    drop(permit);
    guard.verify()?;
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
    if ticket.prepared.as_ref() != Some(&plan.prepared(peer, state, &document, digest)?) {
        return Err(Error::Placement);
    }
    plan.guard()?.verify()?;
    peer.check()?;
    ticket.check(&assignment, broker)?;
    channel.send(&Reply::Go)
}
