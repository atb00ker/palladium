use std::fs::{self, File};
use std::io;
use std::path::Path;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, OFlags, major, minor, statat};
use rustix::process::{Pid, PidfdFlags, pidfd_open};

use crate::api::inventory::installed_pause::files::{identity, protected};
use crate::api::inventory::installed_pause::{EXE, refused};

pub(super) struct Peer {
    pub pid: Pid,
    pidfd: OwnedFd,
    proc: File,
    group: Vec<u8>,
    input: Option<(u64, u64)>,
}

impl Peer {
    pub(super) fn pin(pid: Pid, input: Option<(u64, u64)>) -> io::Result<Self> {
        let pidfd = pidfd_open(pid, PidfdFlags::empty())?;
        let proc = protected(
            Path::new(&format!("/proc/{}", pid.as_raw_nonzero())),
            OFlags::DIRECTORY | OFlags::RDONLY,
        )?;
        let group = fs::read("/proc/self/cgroup")?;
        let peer = Self {
            pid,
            pidfd,
            proc,
            group,
            input,
        };
        peer.check()?;
        Ok(peer)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        let executable = identity(&protected(Path::new(EXE), OFlags::RDONLY)?)?;
        let running = statat(&self.proc, "exe", AtFlags::empty())?;
        if let Some(expected) = self.input {
            let current = statat(&self.proc, "fd/0", AtFlags::empty())?;
            if (current.st_dev, current.st_ino) != expected {
                return Err(refused(
                    "supervisor input no longer matches the private socket",
                ));
            }
        }
        if (running.st_dev, running.st_ino) != executable
            || identity(&File::open("/proc/self/exe")?)? != executable
            || self.group.is_empty()
            || fs::read("/proc/self/cgroup")? != self.group
            || fs::read(format!("/proc/{}/cgroup", self.pid.as_raw_nonzero()))? != self.group
            || poll(
                &mut [PollFd::new(&self.pidfd, PollFlags::IN)],
                Some(&Timespec::default()),
            )? != 0
        {
            return Err(refused(
                "private supervisor peer or service identity changed",
            ));
        }
        Ok(())
    }

    pub(super) fn lock(&self, descriptor: i32, lock: (u64, u64), released: bool) -> io::Result<()> {
        self.check()?;
        let current = statat(&self.proc, format!("fd/{descriptor}"), AtFlags::empty())?;
        if descriptor < 3 || (current.st_dev, current.st_ino) != lock {
            return Err(refused("supervisor lock descriptor changed"));
        }
        if released {
            check_unlocked(self.pid, descriptor, lock)?;
        } else {
            check_lock(self.pid, descriptor, lock)?;
        }
        self.check()
    }
}

// Contention alone cannot distinguish another reader or some unrelated writer.
pub(super) fn check_lock(pid: Pid, descriptor: i32, lock: (u64, u64)) -> io::Result<()> {
    let pid = pid.as_raw_nonzero().get();
    let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{descriptor}"))?;
    verify_owner(&info, pid, lock, "WRITE")
}

pub(super) fn check_unlocked(pid: Pid, descriptor: i32, lock: (u64, u64)) -> io::Result<()> {
    let pid = pid.as_raw_nonzero().get();
    let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{descriptor}"))?;
    if info.lines().any(|line| line.starts_with("lock:"))
        || !info.lines().any(|line| {
            line.strip_prefix("ino:")
                .is_some_and(|ino| ino.trim() == lock.1.to_string())
        })
    {
        return Err(refused("could not verify supervisor unlock"));
    }
    Ok(())
}

pub(in crate::api::inventory::installed_pause) fn check_shared(
    pid: Pid,
    descriptor: i32,
    lock: (u64, u64),
) -> io::Result<()> {
    let pid = pid.as_raw_nonzero().get();
    let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{descriptor}"))?;
    verify_owner(&info, pid, lock, "READ")
}

fn verify_owner(info: &str, pid: i32, lock: (u64, u64), kind: &str) -> io::Result<()> {
    let mut locks = info.lines().filter_map(|line| line.strip_prefix("lock:"));
    let key = format!("{:02x}:{:02x}:{}", major(lock.0), minor(lock.0), lock.1);
    let expected = [
        "1:",
        "FLOCK",
        "ADVISORY",
        kind,
        &pid.to_string(),
        &key,
        "0",
        "EOF",
    ];
    if !locks
        .next()
        .is_some_and(|line| line.split_whitespace().eq(expected))
        || locks.next().is_some()
    {
        return Err(refused("could not verify the expected whole-file lock"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::fd::AsRawFd;

    use rustix::fs::{FlockOperation, flock};
    use rustix::process::getpid;

    #[test]
    fn requires_exact_current_whole_file_writer() -> io::Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let lock = identity(file.as_file())?;
        let fd = file.as_raw_fd();
        let check = || check_lock(getpid(), fd, lock);
        assert!(check().is_err());
        flock(&file, FlockOperation::NonBlockingLockShared)?;
        assert!(check().is_err());
        check_shared(getpid(), fd, lock)?;
        assert!(check_unlocked(getpid(), fd, lock).is_err());
        flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        check()?;
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
        assert!(verify_owner(&info, -1, lock, "WRITE").is_err());
        assert!(check_shared(getpid(), fd, lock).is_err());
        assert!(check_unlocked(getpid(), fd, lock).is_err());
        assert!(check_lock(getpid(), fd, (lock.0, lock.1 ^ 1)).is_err());
        assert!(check_lock(getpid(), file.reopen()?.as_raw_fd(), lock).is_err());
        flock(&file, FlockOperation::Unlock)?;
        assert!(check().is_err());
        check_unlocked(getpid(), fd, lock)?;
        assert!(check_shared(getpid(), fd, lock).is_err());
        Ok(())
    }
}
