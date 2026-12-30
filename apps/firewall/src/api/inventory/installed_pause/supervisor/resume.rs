//! Acknowledgment, publication and explicit unlock on the private child channel.
use std::io;
use std::time::Instant;

use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{RecvFlags, recv};
use rustix::process::getpid;
use serde::{Deserialize, Serialize};

use crate::api::inventory::installed_pause::files::Lease;
use crate::api::inventory::installed_pause::supervisor::owner::{Peer, check_lock, check_unlocked};
use crate::api::inventory::installed_pause::supervisor::{Ack, Writer, channel, verify};
use crate::api::inventory::installed_pause::{invalid, refused, remaining, token};
use crate::api::inventory::tests::pause::wire::{Held, Request};
use crate::sessions::new_token;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Advance,
    Changed,
    Release,
    ReleaseComplete,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Transition {
    phase: Phase,
    ack: Ack,
    nonce: [u8; 16],
    marker: Held,
}

fn successor(old: &Held, new: &Held) -> bool {
    new.directory == old.directory
        && new.lock == old.lock
        && new.marker.0 == old.marker.0
        && new.marker != old.marker
        && old.generation.checked_add(1) == Some(new.generation)
}

pub(in crate::api::inventory::installed_pause) struct Released {
    writer: Writer,
    pub(in crate::api::inventory::installed_pause) request: Request,
}

impl Writer {
    pub(in crate::api::inventory::installed_pause) fn advance(
        self,
        ack: Ack,
        check: impl Fn(&Held) -> io::Result<()>,
    ) -> io::Result<Released> {
        let peer = &self.supervisor;
        let old = &self.held.request.held;
        let nonce = token(&new_token()?)?;
        let mut step = Transition {
            phase: Phase::Advance,
            ack,
            nonce,
            marker: old.clone(),
        };
        self.check()?;
        check(old)?;
        channel::write(&peer.socket, &step, peer.deadline)?;
        let changed: Transition = channel::read(&peer.socket, peer.child.pid, peer.deadline)?;
        step.phase = Phase::Changed;
        step.marker = changed.marker.clone();
        if step != changed || !successor(old, &step.marker) {
            return Err(refused(
                "supervisor did not publish the exact next generation",
            ));
        }
        self.check()?;
        check(&step.marker)?;
        self.check()?;
        step.phase = Phase::Release;
        channel::write(&peer.socket, &step, peer.deadline)?;
        step.phase = Phase::ReleaseComplete;
        if channel::read::<Transition>(&peer.socket, peer.child.pid, peer.deadline)? != step {
            return Err(refused("missing authenticated release completion"));
        }
        let request = Request {
            held: step.marker,
            nonce,
            flushed: 2,
            ..self.held.request.clone()
        };
        let released = Released {
            writer: self,
            request,
        };
        released.check()?;
        check(&released.request.held)?;
        Ok(released)
    }
}

impl Released {
    pub(in crate::api::inventory::installed_pause) fn check(&self) -> io::Result<()> {
        let peer = &self.writer.supervisor;
        peer.child
            .lock(self.writer.held.descriptor, self.request.held.lock, true)?;
        remaining(peer.deadline).map(|_| ())
    }

    pub(in crate::api::inventory::installed_pause) fn finish(self) -> io::Result<()> {
        self.check()?;
        self.writer.supervisor.finish()
    }
}

pub(super) fn advance(
    socket: &io::Stdin,
    lease: &Lease,
    parent: &Peer,
    ack: Ack,
    previous: [u8; 16],
    deadline: Instant,
) -> io::Result<()> {
    let mut step: Transition = channel::read(socket, parent.pid, deadline)?;
    let held = &ack.held;
    let original = &held.request;
    if step.phase != Phase::Advance
        || step.ack != ack
        || step.marker != original.held
        || [[0; 16], previous, original.nonce, held.challenge].contains(&step.nonce)
    {
        return Err(refused("unexpected generation advance"));
    }
    let exclusive = |request: &Request| {
        verify(lease, parent, request)?;
        check_lock(getpid(), held.descriptor, request.held.lock)?;
        remaining(deadline).map(|_| ())
    };
    let next = lease.advance(&original.held, || exclusive(original))?;
    let request = Request {
        held: next.clone(),
        ..original.clone()
    };
    exclusive(&request)?;
    step.phase = Phase::Changed;
    step.marker = next;
    channel::write(socket, &step, deadline)?;
    step.phase = Phase::Release;
    if channel::read::<Transition>(socket, parent.pid, deadline)? != step {
        return Err(refused("missing explicit generation release"));
    }
    exclusive(&request)?;
    lease.unlock()?;
    let unlocked = || {
        verify(lease, parent, &request)?;
        check_unlocked(getpid(), held.descriptor, request.held.lock)?;
        remaining(deadline).map(|_| ())
    };
    unlocked()?;
    step.phase = Phase::ReleaseComplete;
    channel::write(socket, &step, deadline)?;
    set_socket_timeout(socket, Timeout::Recv, Some(remaining(deadline)?))?;
    if recv(socket, &mut [0u8; 1], RecvFlags::empty())?.1 != 0 {
        return Err(invalid("unexpected bytes after generation release"));
    }
    unlocked()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_the_same_lock_and_an_exact_marker_successor() {
        let old = Held {
            directory: (1, 2),
            lock: (1, 3),
            marker: (1, 4),
            generation: 1,
        };
        let next = Held {
            marker: (1, 5),
            generation: 2,
            ..old.clone()
        };
        assert!(successor(&old, &next));
        for wrong in [
            Held {
                marker: old.marker,
                ..next.clone()
            },
            Held {
                marker: (2, 5),
                ..next.clone()
            },
            Held {
                lock: (1, 6),
                ..next.clone()
            },
            Held {
                directory: (1, 7),
                ..next.clone()
            },
            Held {
                generation: 1,
                ..next.clone()
            },
            Held {
                generation: 3,
                ..next.clone()
            },
        ] {
            assert!(!successor(&old, &wrong));
        }
    }
}
