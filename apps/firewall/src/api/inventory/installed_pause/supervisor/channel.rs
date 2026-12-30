//! One private sequenced-packet pair. Socketpair peer credentials describe
//! the creator, so every record also needs its actual sender's credentials.
use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags, recvmsg, send,
};
use rustix::process::{Pid, getgid};
use rustix::time::{ClockId, clock_gettime};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::api::inventory::installed_pause::{invalid, refused, remaining};

const LIMIT: usize = 4096;
const DEADLINE: &str = "PALLADIUM_FIXTURE_DEADLINE_NS";

fn monotonic() -> io::Result<Duration> {
    Duration::try_from(clock_gettime(ClockId::Monotonic)).map_err(|_| invalid("invalid clock"))
}

pub(super) fn set_deadline(
    command: &mut std::process::Command,
    deadline: Instant,
) -> io::Result<()> {
    let end = monotonic()? + remaining(deadline)?;
    command.env(DEADLINE, end.as_nanos().to_string());
    Ok(())
}

pub(super) fn deadline() -> io::Result<Instant> {
    let start = Instant::now();
    let end = std::env::var(DEADLINE)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| invalid("missing supervisor deadline"))?;
    let left = Duration::from_nanos(end)
        .checked_sub(monotonic()?)
        .filter(|left| *left <= Duration::from_secs(30))
        .ok_or(io::ErrorKind::TimedOut)?;
    Ok(start + left)
}

pub(super) fn write(
    socket: impl AsFd,
    value: &impl Serialize,
    deadline: Instant,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    set_socket_timeout(&socket, Timeout::Send, Some(remaining(deadline)?))?;
    if bytes.len() > LIMIT || send(socket, &bytes, SendFlags::NOSIGNAL)? != bytes.len() {
        return Err(invalid("incomplete supervisor record"));
    }
    remaining(deadline).map(|_| ())
}

pub(super) fn read<T: DeserializeOwned>(
    socket: impl AsFd,
    pid: Pid,
    deadline: Instant,
) -> io::Result<T> {
    set_socket_timeout(&socket, Timeout::Recv, Some(remaining(deadline)?))?;
    let mut bytes = [0; LIMIT];
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut controls = RecvAncillaryBuffer::new(&mut storage);
    let frame = recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut controls,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    if frame.bytes == 0
        || frame
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(invalid("missing or truncated supervisor record"));
    }
    let mut messages = controls.drain();
    let Some(RecvAncillaryMessage::ScmCredentials(sender)) = messages.next() else {
        return Err(refused("missing supervisor channel credentials"));
    };
    if sender.pid != pid
        || !sender.uid.is_root()
        || sender.gid != getgid()
        || messages.next().is_some()
    {
        return Err(refused("unexpected supervisor channel sender"));
    }
    remaining(deadline)?;
    Ok(serde_json::from_slice(&bytes[..frame.bytes])?)
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustix::net::sockopt::set_socket_passcred;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use rustix::process::getpid;

    use crate::api::inventory::installed_pause::supervisor::Ack;

    #[test]
    fn rejects_wrong_sender_and_missing_acknowledgment() -> io::Result<()> {
        let (rx, tx) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let deadline = Instant::now() + Duration::from_secs(2);
        set_socket_passcred(&rx, true)?;
        write(&tx, &true, deadline)?;
        let other = Pid::from_raw(getpid().as_raw_nonzero().get() + 1).unwrap();
        assert!(
            read::<bool>(&rx, other, deadline)
                .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
        );
        drop(tx);
        assert!(
            read::<Ack>(&rx, getpid(), deadline)
                .is_err_and(|error| error.kind() == io::ErrorKind::InvalidData)
        );
        Ok(())
    }
}
