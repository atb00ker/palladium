//! Live transport custody for the dedicated retained-namespace debug fixture.
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use palladium_firewall_inventory::PodmanSetup;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::{Mode, OFlags, openat};
use rustix::process::{Pid, PidfdFlags, PidfdGetfdFlags, pidfd_getfd, pidfd_open};
use serde::Deserialize;

use crate::linux::Error;
use crate::linux::managed::podman::launcher::RetainedNamespace;
use crate::linux::managed::require;
use crate::linux::peer::{self, Identity, identity};
use crate::linux::store::read;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TransportApproval {
    pub(super) pid: i32,
    pub(super) pidfd: i32,
    pub(super) tap_fd: i32,
}

pub(super) struct Transport<'a> {
    approved: TransportApproval,
    supervisor: i32,
    setup: &'a PodmanSetup,
    network: &'a RetainedNamespace,
    namespaces: [[u64; 2]; 2],
    pidfd: OwnedFd,
    executable: File,
    tap: String,
}

impl<'a> Transport<'a> {
    pub(super) fn pin(
        approved: TransportApproval,
        supervisor: i32,
        setup: &'a PodmanSetup,
        network: &'a RetainedNamespace,
        namespaces: [[u64; 2]; 2],
    ) -> Result<Self, Error> {
        require(approved.pid > 1 && approved.pidfd >= 3 && approved.tap_fd >= 3)?;
        let supervisor_pid = Pid::from_raw(supervisor).ok_or(Error::Approval)?;
        let supervisor_fd = pidfd_open(supervisor_pid, PidfdFlags::empty())?;
        let pidfd = pidfd_getfd(&supervisor_fd, approved.pidfd, PidfdGetfdFlags::empty())?;
        let token = Path::new(network.path())
            .parent()
            .and_then(Path::file_name)
            .and_then(|token| token.to_str())
            .and_then(|token| token.get(..12))
            .ok_or(Error::Approval)?;
        let pasta = fs::canonicalize("/usr/bin/pasta")?;
        let current = fs::read_link(format!("/proc/{}/exe", approved.pid))?;
        let executable = current
            .to_str()
            .filter(|path| {
                matches!(
                    *path,
                    "/usr/bin/pasta"
                        | "/usr/bin/passt"
                        | "/usr/bin/pasta.avx2"
                        | "/usr/bin/passt.avx2"
                ) && (current == pasta || path.ends_with(".avx2"))
            })
            .ok_or(Error::Approval)?;
        require(peer::trusted(executable)?.is_file())?;
        let transport = Self {
            approved,
            supervisor,
            setup,
            network,
            namespaces,
            pidfd,
            executable: peer::open(executable, OFlags::PATH)?,
            tap: format!("pdt{token}"),
        };
        transport.check()?;
        Ok(transport)
    }

    fn alive(&self) -> Result<(), Error> {
        require(
            poll(
                &mut [PollFd::new(&self.pidfd, PollFlags::IN)],
                Some(&Timespec::default()),
            )? == 0,
        )
    }

    pub(super) fn check_live(&self) -> Result<(), Error> {
        self.alive()?;
        let expected_pid = format!("Pid:\t{}", self.approved.pid);
        let pinned = fs::read_to_string(format!("/proc/self/fdinfo/{}", self.pidfd.as_raw_fd()))?;
        let supervisor_fdinfo = format!("/proc/{}/fdinfo/{}", self.supervisor, self.approved.pidfd);
        let retained = fs::read_to_string(supervisor_fdinfo)?;
        let status = fs::read_to_string(format!("/proc/{}/status", self.approved.pid))?;
        let tap_info = fs::read_to_string(format!(
            "/proc/{}/fdinfo/{}",
            self.approved.pid, self.approved.tap_fd
        ))?;
        require(
            pinned.lines().any(|line| line == expected_pid)
                && retained.lines().any(|line| line == expected_pid)
                && fs::read_link(format!(
                    "/proc/{}/fd/{}",
                    self.supervisor, self.approved.pidfd
                ))?
                .as_os_str()
                    == "anon_inode:[pidfd]"
                && status.lines().any(|line| {
                    line.strip_prefix("PPid:")
                        .is_some_and(|pid| pid.trim().parse::<i32>() == Ok(self.supervisor))
                })
                && tap_info
                    .lines()
                    .filter_map(|line| line.strip_prefix("iff:"))
                    .map(str::trim)
                    .eq([self.tap.as_str()]),
        )?;
        self.alive()
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        self.check_live()?;
        let path = format!("/proc/{}", self.approved.pid);
        let proc = peer::open(&path, OFlags::PATH | OFlags::DIRECTORY)?;
        let open_proc = |path: &str, flags| -> Result<File, Error> {
            Ok(openat(&proc, path, flags | OFlags::CLOEXEC, Mode::empty())?.into())
        };
        let text = |path: &str| -> Result<String, Error> {
            let bytes = read(&open_proc(path, OFlags::RDONLY)?, 64 * 1024)?;
            String::from_utf8(bytes).map_err(|_| Error::Approval)
        };
        let status = text("status")?;
        let uid = self.setup.uid.to_string();
        let gid = self.setup.gid.to_string();
        for (name, value) in [("Uid:", &uid), ("Gid:", &gid)] {
            require(
                status
                    .lines()
                    .filter_map(|line| line.strip_prefix(name))
                    .flat_map(str::split_whitespace)
                    .eq(std::iter::repeat_n(value.as_str(), 4)),
            )?;
        }
        require(
            text("cgroup")? == fs::read_to_string(format!("/proc/{}/cgroup", self.supervisor))?
                && identity(&open_proc("exe", OFlags::PATH)?.metadata()?)
                    == identity(&self.executable.metadata()?),
        )?;
        let namespace = |kind: &str| -> Result<Identity, Error> {
            Ok(identity(
                &open_proc(&format!("ns/{kind}"), OFlags::PATH)?.metadata()?,
            ))
        };
        require(
            namespace("user")? == self.namespaces[0]
                && namespace("mnt")? == self.namespaces[1]
                && namespace("net")? == identity(&fs::metadata("/proc/self/ns/net")?)
                && proc.metadata()?.uid() == self.setup.uid,
        )?;
        let expected = [
            "-f",
            "--netns-only",
            "--netns",
            self.network.path(),
            "--config-net",
            "-i",
            "pdroute",
            "-I",
            &self.tap,
            "--outbound-if4",
            "pdroute",
            "--outbound-if6",
            "pdroute",
            "--no-map-gw",
            "--no-splice",
            "-t",
            "none",
            "-u",
            "none",
            "-T",
            "none",
            "-U",
            "none",
            "",
        ];
        require(text("cmdline")?.split('\0').skip(1).eq(expected))?;
        crate::linux::tapproof::verify(
            &self.pidfd,
            self.approved.tap_fd,
            &self.tap,
            self.network.identity()?,
        )?;
        self.check_live()
    }
}
