use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::Instant;

use palladium_firewall::contract::MAX_REQUEST;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, OFlags, fstat, statat};
use rustix::net::sockopt::{Timeout, set_socket_passcred, set_socket_timeout, socket_peercred};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags,
    SocketAddrUnix, SocketFlags, SocketType, UCred, connect, recvmsg, send, socket_with,
};
use rustix::process::{PidfdFlags, pidfd_open};

use crate::api::inventory::INVENTORY_SOCKET;
use crate::api::inventory::installed_pause::files::{exact, identity, protected};
use crate::api::inventory::installed_pause::supervisor::owner::check_shared;
use crate::api::inventory::installed_pause::{Mode, command, invalid, refused, remaining};

const WORKER: &str = "/usr/lib/palladium/palladium-inventory-pause-exchange";
const TEMPLATE: &str = "/usr/lib/systemd/system/palladium-inventory@.service";
const DROP_IN: &str = "/run/systemd/system/palladium-inventory@.service.d/pause-exchange.conf";

fn listener() -> io::Result<(u64, u64)> {
    protected(Path::new("/run"), OFlags::RDONLY | OFlags::DIRECTORY)?;
    let node = fs::symlink_metadata(INVENTORY_SOCKET)?;
    if !node.file_type().is_socket() || node.uid() != 0 || node.mode() & 0o7777 != 0o600 {
        return Err(refused("installed inventory listener is not private"));
    }
    Ok((node.dev(), node.ino()))
}

pub(super) struct Connection {
    socket: OwnedFd,
    listener: (u64, u64),
    sender: Option<UCred>,
}

impl Connection {
    pub(super) fn connect(deadline: Instant) -> io::Result<Self> {
        let listener = listener()?;
        let socket = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )?;
        set_socket_passcred(&socket, true)?;
        set_socket_timeout(&socket, Timeout::Send, Some(remaining(deadline)?))?;
        connect(&socket, &SocketAddrUnix::new(INVENTORY_SOCKET)?)?;
        let connection = Self {
            socket,
            listener,
            sender: None,
        };
        connection.check_listener()?;
        Ok(connection)
    }

    fn check_listener(&self) -> io::Result<()> {
        let peer = socket_peercred(&self.socket)?;
        if !peer.uid.is_root()
            || peer.pid.as_raw_nonzero().get() != 1
            || listener()? != self.listener
        {
            return Err(refused(
                "inventory connection changed its root systemd listener",
            ));
        }
        Ok(())
    }

    pub(super) fn receive(&mut self, deadline: Instant) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        while (line.len() as u64) < MAX_REQUEST {
            set_socket_timeout(&self.socket, Timeout::Recv, Some(remaining(deadline)?))?;
            let mut bytes = [0; 4096];
            let limit = bytes.len().min(MAX_REQUEST as usize - line.len());
            let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
            let mut controls = RecvAncillaryBuffer::new(&mut storage);
            let frame = recvmsg(
                &self.socket,
                &mut [IoSliceMut::new(&mut bytes[..limit])],
                &mut controls,
                RecvFlags::CMSG_CLOEXEC,
            )?;
            if frame.bytes == 0
                || frame
                    .flags
                    .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
            {
                return Err(invalid("truncated installed worker frame"));
            }
            let mut messages = controls.drain();
            let Some(RecvAncillaryMessage::ScmCredentials(sender)) = messages.next() else {
                return Err(refused("worker frame did not carry kernel credentials"));
            };
            if !sender.uid.is_root()
                || sender.pid.as_raw_nonzero().get() <= 1
                || *self.sender.get_or_insert(sender) != sender
                || messages.next().is_some()
            {
                return Err(refused("worker frame changed sender or ancillary shape"));
            }
            let bytes = &bytes[..frame.bytes];
            line.extend_from_slice(bytes);
            if let Some(newline) = bytes.iter().position(|byte| *byte == b'\n') {
                if newline + 1 != bytes.len() {
                    return Err(invalid("unexpected additional worker frame bytes"));
                }
                remaining(deadline)?;
                return Ok(line);
            }
        }
        Err(invalid("worker frame exceeded its bound"))
    }

    pub(super) fn send(&self, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
        while !bytes.is_empty() {
            set_socket_timeout(&self.socket, Timeout::Send, Some(remaining(deadline)?))?;
            let count = send(&self.socket, bytes, SendFlags::NOSIGNAL)?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            bytes = &bytes[count..];
        }
        remaining(deadline)?;
        Ok(())
    }

    pub(super) fn worker(&self, owner: u32, mode: Mode, deadline: Instant) -> io::Result<Worker> {
        let sender = self
            .sender
            .ok_or_else(|| refused("no credentialed worker frame"))?;
        let raw_pid = sender.pid.as_raw_nonzero().get();
        let pidfd = pidfd_open(sender.pid, PidfdFlags::empty())?;
        let proc = protected(
            Path::new(&format!("/proc/{raw_pid}")),
            OFlags::DIRECTORY | OFlags::RDONLY,
        )?;
        let unit = command(
            deadline,
            "/usr/bin/systemctl",
            &[
                "--system",
                "list-units",
                "--type=service",
                "--state=running",
                "--plain",
                "--no-legend",
                "--no-pager",
                "palladium-inventory@*.service",
            ],
        )?;
        let mut units = unit.lines();
        let unit = units
            .next()
            .and_then(|line| line.split_whitespace().next())
            .filter(|name| name.starts_with("palladium-inventory@") && name.ends_with(".service"))
            .ok_or_else(|| refused("no installed inventory worker unit"))?;
        if units.next().is_some() {
            return Err(refused("more than one installed inventory worker"));
        }
        let worker = Worker {
            pidfd,
            proc,
            sender,
            unit: unit.into(),
            owner,
            mode,
            endpoint: (0, 0),
        };
        let endpoint = worker.endpoint()?;
        let worker = Worker { endpoint, ..worker };
        worker.check(self, deadline)?;
        Ok(worker)
    }
}

pub(super) struct Worker {
    pidfd: OwnedFd,
    proc: File,
    sender: UCred,
    unit: String,
    owner: u32,
    mode: Mode,
    endpoint: (u64, u64),
}

impl Worker {
    pub(super) fn shared(&self, descriptor: i32, lock: (u64, u64)) -> io::Result<()> {
        let current = statat(&self.proc, format!("fd/{descriptor}"), AtFlags::empty())?;
        if descriptor < 3 || (current.st_dev, current.st_ino) != lock {
            return Err(refused("resumed reader descriptor changed"));
        }
        check_shared(self.sender.pid, descriptor, lock)
    }

    fn endpoint(&self) -> io::Result<(u64, u64)> {
        let input = statat(&self.proc, "fd/0", AtFlags::empty())?;
        let output = statat(&self.proc, "fd/1", AtFlags::empty())?;
        if FileType::from_raw_mode(input.st_mode) != FileType::Socket
            || input.st_uid != 0
            || (input.st_dev, input.st_ino) != (output.st_dev, output.st_ino)
        {
            return Err(refused(
                "installed worker does not share its accepted socket",
            ));
        }
        Ok((input.st_dev, input.st_ino))
    }

    pub(super) fn check(&self, connection: &Connection, deadline: Instant) -> io::Result<()> {
        connection.check_listener()?;
        if connection.sender != Some(self.sender) {
            return Err(refused("fixture connection lost its authenticated worker"));
        }
        let observed = command(
            deadline,
            "/usr/bin/systemctl",
            &[
                "--system",
                "show",
                "--all",
                "--property=Id,ActiveState,SubState,MainPID,FragmentPath,DropInPaths",
                &self.unit,
            ],
        )?;
        let observed: BTreeMap<_, _> = observed
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let pid = self.sender.pid.as_raw_nonzero().get().to_string();
        for (field, value) in [
            ("Id", self.unit.as_str()),
            ("ActiveState", "active"),
            ("SubState", "running"),
            ("MainPID", &pid),
            ("DropInPaths", DROP_IN),
        ] {
            if observed.get(field) != Some(&value) {
                return Err(refused("installed inventory unit changed identity"));
            }
        }
        let fragment = observed
            .get("FragmentPath")
            .ok_or_else(|| refused("missing worker template"))?;
        if identity(&protected(Path::new(fragment), OFlags::RDONLY)?)?
            != identity(&protected(Path::new(TEMPLATE), OFlags::RDONLY)?)?
        {
            return Err(refused(
                "inventory worker is not using the packaged template",
            ));
        }
        let args = match self.mode {
            Mode::Offline => format!(
                "--stream-pause-exchange-fixture {} --hold-for-verifier",
                self.owner
            ),
            Mode::Live | Mode::Trial | Mode::Acknowledgment => {
                format!("--stream-pause-live-exchange-fixture {}", self.owner)
            }
            Mode::Resume => format!("--stream-pause-resume-exchange-fixture {}", self.owner),
        };
        exact(
            DROP_IN,
            format!("[Service]\nExecStart=\nExecStart={WORKER} {args}\n").as_bytes(),
            false,
        )?;
        let executable = protected(Path::new(WORKER), OFlags::RDONLY)?;
        let running = statat(&self.proc, "exe", AtFlags::empty())?;
        let local = fstat(&connection.socket)?;
        let endpoint = self.endpoint()?;
        if !executable.metadata()?.is_file()
            || identity(&executable)? != (running.st_dev, running.st_ino)
            || endpoint != self.endpoint
            || endpoint == connection.listener
            || endpoint == (local.st_dev, local.st_ino)
            || poll(
                &mut [PollFd::new(&self.pidfd, PollFlags::IN)],
                Some(&Timespec::default()),
            )? != 0
        {
            return Err(refused(
                "installed worker executable, liveness or endpoint changed",
            ));
        }
        remaining(deadline)?;
        Ok(())
    }
}
