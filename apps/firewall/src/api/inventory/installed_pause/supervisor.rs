//! A separate child inside the installed test service. No listening socket.
mod channel;
pub(super) mod owner;
mod resume;
pub(super) use crate::api::inventory::installed_pause::supervisor::resume::Released;

use std::fs;
use std::io;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fd::OwnedFd;
use rustix::fs::fstat;
use rustix::net::sockopt::{
    Timeout, set_socket_passcred, set_socket_timeout, socket_peercred, socket_type,
};
use rustix::net::{
    AddressFamily, RecvFlags, Shutdown, SocketFlags, SocketType, recv, shutdown, socketpair,
};
use rustix::process::{Pid, getpid, getppid};
use serde::{Deserialize, Serialize};

use crate::api::inventory::digest;
use crate::api::inventory::installed_pause::files::Lease;
use crate::api::inventory::installed_pause::supervisor::owner::{Peer, check_lock};
use crate::api::inventory::installed_pause::{
    BOOT, EXE, Mode, invalid, preflight, refused, remaining, token,
};
use crate::api::inventory::tests::pause::wire::Request;
use crate::sessions::new_token;

const HELPER: &str = "api::inventory::installed_pause::supervisor::hold_lease";
const RESUME_HELPER: &str = "api::inventory::installed_pause::supervisor::advance_lease";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Held {
    request: Request,
    descriptor: i32,
    challenge: [u8; 16],
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Ack {
    held: Held,
    sequence: u64,
    revision: String,
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub(super) struct Supervisor {
    process: Process,
    socket: OwnedFd,
    child: Peer,
    deadline: Instant,
}

impl Supervisor {
    pub(super) fn contend(request: &Request, mode: Mode, deadline: Instant) -> io::Result<Self> {
        let helper = match mode {
            Mode::Acknowledgment => HELPER,
            Mode::Resume => RESUME_HELPER,
            _ => return Err(invalid("unexpected supervisor mode")),
        };
        let (socket, input) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        set_socket_passcred(&socket, true)?;
        set_socket_passcred(&input, true)?;
        let endpoint = fstat(&input)?;
        let mut command = Command::new(EXE);
        command
            .env_clear()
            .args([helper, "--exact", "--ignored", "--nocapture"])
            .stdin(Stdio::from(input))
            .stdout(Stdio::null());
        channel::set_deadline(&mut command, deadline)?;
        let process = Process(command.spawn()?);
        drop(command);
        let pid =
            Pid::from_raw(i32::try_from(process.0.id()).map_err(|_| invalid("invalid child PID"))?)
                .ok_or_else(|| invalid("missing child PID"))?;
        let child = Peer::pin(pid, Some((endpoint.st_dev, endpoint.st_ino)))?;
        channel::write(&socket, request, deadline)?;
        if channel::read::<Request>(&socket, pid, deadline)? != *request {
            return Err(refused("supervisor contention echo changed"));
        }
        child.check()?;
        Ok(Self {
            process,
            socket,
            child,
            deadline,
        })
    }

    pub(super) fn acquire(self, request: &Request) -> io::Result<Writer> {
        self.child.check()?;
        channel::write(&self.socket, request, self.deadline)?;
        let held: Held = channel::read(&self.socket, self.child.pid, self.deadline)?;
        if held.request != *request || held.challenge == [0; 16] || held.challenge == request.nonce
        {
            return Err(refused("supervisor acquisition challenge changed"));
        }
        let writer = Writer {
            supervisor: self,
            held,
        };
        writer.check()?;
        Ok(writer)
    }
}

pub(super) struct Writer {
    supervisor: Supervisor,
    held: Held,
}

impl Writer {
    pub(super) fn check(&self) -> io::Result<()> {
        self.supervisor
            .child
            .lock(self.held.descriptor, self.held.request.held.lock, false)?;
        remaining(self.supervisor.deadline).map(|_| ())
    }

    pub(super) fn acknowledge(&self, revision: &str) -> io::Result<Ack> {
        let peer = &self.supervisor;
        let ack = Ack {
            held: self.held.clone(),
            sequence: 2,
            revision: revision.to_owned(),
        };
        self.check()?;
        channel::write(&peer.socket, &ack, peer.deadline)?;
        if channel::read::<Ack>(&peer.socket, peer.child.pid, peer.deadline)? != ack {
            return Err(refused(
                "supervisor did not echo the rollback acknowledgment",
            ));
        }
        self.check()?;
        Ok(ack)
    }

    pub(super) fn finish(self) -> io::Result<()> {
        self.check()?;
        self.supervisor.finish()
    }
}

impl Supervisor {
    fn finish(mut self) -> io::Result<()> {
        let peer = &mut self;
        shutdown(&peer.socket, Shutdown::Write)?;
        loop {
            let left = remaining(peer.deadline)?;
            if let Some(status) = peer.process.0.try_wait()? {
                if !status.success() {
                    return Err(refused("supervisor did not finish cleanly"));
                }
                return Ok(());
            }
            thread::sleep(left.min(Duration::from_millis(10)));
        }
    }
}

fn verify(lease: &Lease, parent: &Peer, request: &Request) -> io::Result<()> {
    parent.check()?;
    if getppid() != Some(parent.pid)
        || request.version != 1
        || request.flushed != 1
        || request.nonce == [0; 16]
        || request.owner != lease.owner
        || request.sources != lease.sources
        || request.held != lease.current()?
        || request.boot != fs::read_to_string(BOOT)?.trim()
    {
        return Err(refused("supervisor fixture scope changed"));
    }
    token(&request.watcher)?;
    Ok(())
}

#[test]
#[ignore = "private child of the installed acknowledgment fixture only"]
fn hold_lease() -> io::Result<()> {
    controller(Mode::Acknowledgment)
}

#[test]
#[ignore = "private child of the installed resume fixture only"]
fn advance_lease() -> io::Result<()> {
    controller(Mode::Resume)
}

fn controller(mode: Mode) -> io::Result<()> {
    let deadline = channel::deadline()?;
    let socket = io::stdin();
    let creator = socket_peercred(&socket)?;
    if !creator.uid.is_root()
        || Some(creator.pid) != getppid()
        || socket_type(&socket)? != SocketType::SEQPACKET
    {
        return Err(refused("expected the installed fixture parent"));
    }
    let parent = Peer::pin(creator.pid, None)?;
    preflight(mode, parent.pid, deadline)?;
    let lease = Lease::open(mode)?;
    let mut baseline: Request = channel::read(&socket, parent.pid, deadline)?;
    verify(&lease, &parent, &baseline)?;
    lease.require_contention()?;
    channel::write(&socket, &baseline, deadline)?;

    let request: Request = channel::read(&socket, parent.pid, deadline)?;
    let previous = std::mem::replace(&mut baseline.nonce, request.nonce);
    if request != baseline || previous == request.nonce {
        return Err(refused("missing distinct post-release challenge"));
    }
    verify(&lease, &parent, &request)?;
    lease.acquire_after_release(deadline)?;
    let held = Held {
        descriptor: lease.descriptor(),
        request,
        challenge: token(&new_token()?)?,
    };
    let check = || {
        verify(&lease, &parent, &held.request)?;
        check_lock(getpid(), held.descriptor, held.request.held.lock)
    };
    check()?;
    channel::write(&socket, &held, deadline)?;
    let ack: Ack = channel::read(&socket, parent.pid, deadline)?;
    if ack.held != held || ack.sequence != 2 || !digest(&ack.revision) {
        return Err(refused("unexpected rollback acknowledgment"));
    }
    check()?;
    channel::write(&socket, &ack, deadline)?;
    if mode == Mode::Resume {
        return resume::advance(&socket, &lease, &parent, ack, previous, deadline);
    }
    // Keep EX through the parent's ownership recheck and closure of the worker connection.
    set_socket_timeout(&socket, Timeout::Recv, Some(remaining(deadline)?))?;
    if recv(&socket, &mut [0u8; 1], RecvFlags::empty())?.1 != 0 {
        return Err(invalid("unexpected post-acknowledgment data"));
    }
    check()?;
    remaining(deadline).map(|_| ())
}
