use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::time::Duration;

use rustix::fd::OwnedFd;
use rustix::net::sockopt::{Timeout, set_socket_passcred, set_socket_timeout, socket_peercred};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags,
    SocketAddrUnix, SocketFlags, SocketType, UCred, bind, connect, listen, recvmsg, send,
    socket_with,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::linux::{Error, ROOT};

const MAX_FRAME: usize = 8192;
const FRAME_WAIT: Duration = Duration::from_secs(30);

#[derive(Deserialize, Serialize)]
pub(crate) struct State {
    pub(crate) id: String,
    pub(crate) status: String,
    pub(crate) pid: u32,
    pub(crate) bundle: String,
}

impl State {
    pub(crate) fn for_oci(&self) -> Result<serde_json::Value, Error> {
        serde_json::to_value(self).map_err(|_| Error::Placement("OCI state"))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Frame {
    Create { id: String, bundle: String },
    Created { state: State },
    Start { state: State },
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reply {
    Create,
    Created,
    Go,
}

pub(crate) fn path(uid: u32) -> String {
    format!("{ROOT}/{uid}.sock")
}

fn socket() -> Result<OwnedFd, Error> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    set_socket_passcred(&fd, true)?;
    Ok(fd)
}

pub(crate) fn listener(path: &str) -> Result<OwnedFd, Error> {
    let fd = socket()?;
    bind(&fd, &SocketAddrUnix::new(path)?)?;
    listen(&fd, 16)?;
    Ok(fd)
}

pub(crate) struct Channel {
    fd: OwnedFd,
    pub(crate) credential: UCred,
}

impl Channel {
    pub(crate) fn open(fd: OwnedFd) -> Result<Self, Error> {
        set_socket_passcred(&fd, true)?;
        set_socket_timeout(&fd, Timeout::Recv, Some(FRAME_WAIT))?;
        set_socket_timeout(&fd, Timeout::Send, Some(FRAME_WAIT))?;
        Ok(Self {
            credential: socket_peercred(&fd)?,
            fd,
        })
    }

    pub(crate) fn connect(path: &str) -> Result<Self, Error> {
        let fd = socket()?;
        set_socket_timeout(&fd, Timeout::Send, Some(FRAME_WAIT))?;
        connect(&fd, &SocketAddrUnix::new(path)?)?;
        Self::open(fd)
    }

    pub(crate) fn send(&self, frame: &impl Serialize) -> Result<(), Error> {
        let bytes = serde_json::to_vec(frame).map_err(|_| Error::Operation)?;
        if bytes.len() > MAX_FRAME || send(&self.fd, &bytes, SendFlags::NOSIGNAL)? != bytes.len() {
            return Err(Error::Operation);
        }
        Ok(())
    }

    pub(crate) fn receive<T: DeserializeOwned>(&self) -> Result<T, Error> {
        let mut bytes = [0; MAX_FRAME];
        let mut control =
            [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1), ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut control);
        let frame = recvmsg(
            &self.fd,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        if frame
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
        {
            return Err(Error::Peer);
        }
        let mut messages = control.drain();
        let credential = messages.next();
        if frame.bytes == 0 && credential.is_none() {
            return Err(Error::Closed);
        }
        if frame.bytes == 0
            || !matches!(credential, Some(RecvAncillaryMessage::ScmCredentials(found)) if found == self.credential)
            || messages.next().is_some()
        {
            return Err(Error::Peer);
        }
        serde_json::from_slice(&bytes[..frame.bytes]).map_err(|_| Error::Operation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::IoSlice;

    use rustix::fd::AsFd;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, sendmsg, socketpair};
    use rustix::process::Pid;

    fn pair() -> (Channel, Channel) {
        let (sender, receiver) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        (
            Channel::open(sender).unwrap(),
            Channel::open(receiver).unwrap(),
        )
    }

    #[test]
    fn rejects_a_message_from_different_credentials() {
        let (sender, mut receiver) = pair();
        sender.send(&Reply::Create).unwrap();
        assert_eq!(receiver.receive::<Reply>().unwrap(), Reply::Create);
        receiver.credential.pid = Pid::INIT;
        sender.send(&Reply::Go).unwrap();
        assert!(matches!(receiver.receive::<Reply>(), Err(Error::Peer)));
    }

    #[test]
    fn reports_closed_channels_separately_from_peer_refusals() {
        let (sender, receiver) = pair();
        send(&sender.fd, &[], SendFlags::NOSIGNAL).unwrap();
        assert!(matches!(receiver.receive::<Reply>(), Err(Error::Peer)));
        drop(sender);
        assert!(matches!(receiver.receive::<Reply>(), Err(Error::Closed)));
    }

    #[test]
    fn rejects_received_descriptors_and_oversized_packets() {
        let (sender, receiver) = pair();
        let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut storage);
        let rights = [sender.fd.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
        sendmsg(
            &sender.fd,
            &[IoSlice::new(br#""go""#)],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        assert!(matches!(receiver.receive::<Reply>(), Err(Error::Peer)));
        send(&sender.fd, &[b' '; MAX_FRAME + 1], SendFlags::NOSIGNAL).unwrap();
        assert!(matches!(receiver.receive::<Reply>(), Err(Error::Peer)));
    }
}
