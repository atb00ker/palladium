use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::{Mode, OFlags, ResolveFlags, openat, openat2};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use tokio::net::unix::UCred;

use crate::config::open;
use crate::endpoint::{SocketIdentity, socket_identity};

const PODMAN: &str = "/usr/bin/podman";

fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn trusted_executable() -> io::Result<File> {
    let file = open(Path::new(PODMAN), OFlags::PATH)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn proc_file(proc: &File, path: &str, flags: OFlags) -> io::Result<File> {
    // These fixed procfs magic links describe the selected kernel process.
    Ok(openat(proc, path, flags | OFlags::CLOEXEC, Mode::empty())?.into())
}

pub(super) struct Listener {
    uid: u32,
    gid: u32,
    pid: i32,
    pidfd: OwnedFd,
    proc_path: PathBuf,
    proc: File,
    exe: File,
    root: File,
    user_namespace: File,
    mount_namespace: File,
}

impl Listener {
    pub(super) fn pin(uid: u32, gid: u32, pid: i32) -> io::Result<Self> {
        if pid <= 1 || matches!(gid, 0 | u32::MAX) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let pidfd = pidfd_open(
            Pid::from_raw(pid).ok_or(io::ErrorKind::InvalidInput)?,
            PidfdFlags::empty(),
        )?;
        let proc_path = PathBuf::from(format!("/proc/{pid}"));
        let proc = open(&proc_path, OFlags::PATH | OFlags::DIRECTORY)?;
        let listener = Self {
            uid,
            gid,
            pid,
            pidfd,
            proc_path,
            exe: trusted_executable()?,
            root: proc_file(&proc, "root", OFlags::PATH | OFlags::DIRECTORY)?,
            user_namespace: proc_file(&proc, "ns/user", OFlags::PATH)?,
            mount_namespace: proc_file(&proc, "ns/mnt", OFlags::PATH)?,
            proc,
        };
        listener.check()?;
        Ok(listener)
    }

    fn alive(&self) -> io::Result<()> {
        let mut watched = [PollFd::new(&self.pidfd, PollFlags::IN)];
        if poll(&mut watched, Some(&Timespec::default()))? != 0 {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(())
    }

    fn check(&self) -> io::Result<()> {
        self.alive()?;
        if identity(&self.proc.metadata()?)
            != identity(&open(&self.proc_path, OFlags::PATH | OFlags::DIRECTORY)?.metadata()?)
            || identity(&self.exe.metadata()?) != identity(&trusted_executable()?.metadata()?)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        for (path, file) in [
            ("exe", &self.exe),
            ("root", &self.root),
            ("ns/user", &self.user_namespace),
            ("ns/mnt", &self.mount_namespace),
        ] {
            if identity(&proc_file(&self.proc, path, OFlags::PATH)?.metadata()?)
                != identity(&file.metadata()?)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        self.alive()
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn namespace_identities(&self) -> io::Result<[[u64; 2]; 2]> {
        let user = self.user_namespace.metadata()?;
        let mount = self.mount_namespace.metadata()?;
        Ok([[user.dev(), user.ino()], [mount.dev(), mount.ino()]])
    }

    pub(super) fn verify_peer(&self, peer: UCred) -> io::Result<()> {
        verify_credentials(peer, self.uid, self.gid, self.pid)?;
        self.check()
    }

    pub(super) fn verify_socket(&self, path: &Path, expected: SocketIdentity) -> io::Result<()> {
        if socket_identity(&self.visible(path)?.metadata()?) != expected {
            return Err(io::ErrorKind::NotConnected.into());
        }
        self.check()
    }

    pub(super) fn visible(&self, path: &Path) -> io::Result<File> {
        self.check()?;
        let relative = path
            .strip_prefix("/")
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let file = openat2(
            &self.root,
            relative,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )?
        .into();
        Ok(file)
    }
}

fn verify_credentials(peer: UCred, uid: u32, gid: u32, pid: i32) -> io::Result<()> {
    if (peer.uid(), peer.gid(), peer.pid()) != (uid, gid, Some(pid)) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[test]
fn require_all_three_listener_credentials() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let (stream, _other) = tokio::net::UnixStream::pair().unwrap();
    let peer = stream.peer_cred().unwrap();
    let (uid, gid, pid) = (peer.uid(), peer.gid(), peer.pid().unwrap());
    assert!(verify_credentials(peer, uid, gid, pid).is_ok());
    assert!(verify_credentials(peer, uid ^ 1, gid, pid).is_err());
    assert!(verify_credentials(peer, uid, gid ^ 1, pid).is_err());
    assert!(verify_credentials(peer, uid, gid, pid ^ 1).is_err());
}
