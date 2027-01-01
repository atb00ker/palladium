use std::fs;
use std::os::unix::fs::MetadataExt;

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde_json::Value;

use crate::{Engine, Error, Expected};

fn directory(path: &str) -> Result<fs::File, Error> {
    Ok(openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(std::io::Error::from)?
    .into())
}

fn unprivileged(status: &str) -> bool {
    ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]
        .iter()
        .all(|key| {
            status
                .lines()
                .any(|line| line == format!("{key}:\t0000000000000000"))
        })
        && status.lines().any(|line| line == "NoNewPrivs:\t1")
        && status
            .lines()
            .any(|line| line.starts_with("NSpid:") && line.ends_with("\t1"))
}

fn reject_sockets(proc: &str) -> Result<(), Error> {
    for descriptor in fs::read_dir(format!("{proc}/fd"))? {
        let entry = descriptor?;
        if fs::read_link(entry.path())?
            .as_os_str()
            .as_encoded_bytes()
            .starts_with(b"socket:")
        {
            return Err(Error::Isolation);
        }
    }
    Ok(())
}

impl Expected<'_> {
    /// Check only the current init's privilege fields. The caller must pin
    /// the task and verify its placement and incarnation separately.
    pub fn verify_init_privileges(&self, pid: u32) -> Result<(), Error> {
        if !self.valid()
            || pid <= 1
            || !unprivileged(&fs::read_to_string(format!("/proc/{pid}/status"))?)
        {
            return Err(Error::Placement);
        }
        Ok(())
    }

    /// Check the created process before OCI start. Compare the returned
    /// PID, proc inode and cgroup inode at both ends of a split launch.
    pub fn placement(&self, state: &Value) -> Result<[u64; 3], Error> {
        if state["status"] != "created"
            || state["id"] != self.container_id
            || state["bundle"] != self.bundle
        {
            return Err(Error::Placement);
        }
        let pid = state["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .ok_or(Error::Placement)?;
        self.verify_init_placement(pid)
    }

    /// Inspect a live PID without constructing a runtime state from a stored record.
    pub fn verify_init_placement(&self, pid: u32) -> Result<[u64; 3], Error> {
        if !self.valid() || pid <= 1 {
            return Err(Error::Placement);
        }
        let id = self.container_id;
        let child = match self.engine {
            Engine::Docker => format!("docker-{id}.scope"),
            Engine::Podman => format!("libpod-{id}.scope/container"),
        };
        let proc = format!("/proc/{pid}");
        let pinned = directory(&proc)?;
        let parent = match self.owner_uid {
            0 => String::new(),
            uid => format!("/user.slice/user-{uid}.slice/user@{uid}.service"),
        };
        let path = format!("{parent}/{}/{child}", self.slice);
        if fs::read_to_string(format!("{proc}/cgroup"))? != format!("0::{path}\n")
            || !unprivileged(&fs::read_to_string(format!("{proc}/status"))?)
            || fs::metadata(format!("{proc}/ns/net"))?.ino()
                == fs::metadata("/proc/self/ns/net")?.ino()
        {
            return Err(Error::Placement);
        }
        reject_sockets(&proc)?;
        let scope = directory(&format!("/sys/fs/cgroup{path}"))?;
        let inode = pinned.metadata()?.ino();
        if fs::metadata(&proc)?.ino() != inode {
            return Err(Error::Placement);
        }
        Ok([u64::from(pid), inode, scope.metadata()?.ino()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_retained_capabilities_or_host_pid() {
        let caps = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"]
            .map(|cap| format!("{cap}:\t0000000000000000"))
            .join("\n");
        let status = format!("{caps}\nNoNewPrivs:\t1\nNSpid:\t1500\t1\n");
        assert!(unprivileged(&status));
        for other in [
            status.replace("CapBnd:\t0", "CapBnd:\t1"),
            status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            status.replace("1500\t1", "1500"),
        ] {
            assert!(!unprivileged(&other));
        }
    }
}
