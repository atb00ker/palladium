use std::fs::{self, File, Metadata};
use std::os::unix::fs::MetadataExt;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat, openat2};
use rustix::process::{Pid, PidfdFlags, pidfd_open};

use crate::linux::protocol::Channel;
use crate::linux::{Error, WRAPPER};

pub(crate) type Identity = [u64; 2];

pub(crate) fn identity(metadata: &Metadata) -> Identity {
    [metadata.dev(), metadata.ino()]
}

pub(crate) fn open(path: &str, flags: OFlags) -> Result<File, Error> {
    Ok(openat2(
        CWD,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?
    .into())
}

pub(crate) fn trusted(path: &str) -> Result<Metadata, Error> {
    let metadata = open(path, OFlags::PATH)?.metadata()?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(Error::Peer);
    }
    Ok(metadata)
}

pub(crate) struct Peer {
    wrapper: &'static str,
    pid: String,
    pidfd: OwnedFd,
    proc: File,
    root: File,
    mountns: Identity,
}

impl Peer {
    pub(crate) fn new(channel: &Channel, owner: u32) -> Result<Self, Error> {
        Self::for_wrapper(channel, owner, WRAPPER)
    }

    pub(super) fn for_wrapper(
        channel: &Channel,
        owner: u32,
        wrapper: &'static str,
    ) -> Result<Self, Error> {
        let credentials = channel.credential;
        if credentials.uid.as_raw() != owner || credentials.pid == Pid::INIT {
            return Err(Error::Peer);
        }
        let pidfd = pidfd_open(credentials.pid, PidfdFlags::empty())?;
        let pid = format!("/proc/{}", credentials.pid.as_raw_nonzero());
        let proc = open(&pid, OFlags::PATH | OFlags::DIRECTORY)?;
        // Follow this exact procfs magic link once to pin the peer's mount root.
        let root = openat(
            &proc,
            "root",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        let mountns = identity(&fs::metadata(format!("{pid}/ns/mnt"))?);
        let peer = Self {
            wrapper,
            pid,
            pidfd,
            proc,
            root,
            mountns,
        };
        peer.check()?;
        Ok(peer)
    }

    fn proc_link(&self, path: &str) -> Result<Metadata, Error> {
        let file: File = openat(
            &self.proc,
            path,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        Ok(file.metadata()?)
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        let mut watched = [PollFd::new(&self.pidfd, PollFlags::IN)];
        let instant = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if poll(&mut watched, Some(&instant))? != 0
            || identity(&self.proc.metadata()?) != identity(&fs::metadata(&self.pid)?)
            || identity(&self.proc_link("root")?) != identity(&self.root.metadata()?)
            || self.namespace("mnt")? != self.mountns
            || identity(&self.proc_link("exe")?) != identity(&trusted(self.wrapper)?)
        {
            return Err(Error::Peer);
        }
        if poll(&mut watched, Some(&instant))? != 0 {
            return Err(Error::Peer);
        }
        Ok(())
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn process_path(&self) -> &str {
        &self.pid
    }

    /// Path components below the selected peer root may never be symlinks.
    pub(crate) fn file(&self, path: &str, flags: OFlags) -> Result<File, Error> {
        self.check()?;
        let file = openat2(
            &self.root,
            path.strip_prefix('/').ok_or(Error::Isolation)?,
            flags | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )?;
        self.check()?;
        Ok(file.into())
    }

    pub(crate) fn namespace(&self, kind: &str) -> Result<Identity, Error> {
        Ok(identity(&self.proc_link(&format!("ns/{kind}"))?))
    }
}
