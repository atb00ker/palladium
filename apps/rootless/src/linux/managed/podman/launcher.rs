//! Only a still-live root supervisor which launched and retained this service.
//! The delegated runtime owner is trusted and must keep other clients quiescent.
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};

use palladium_firewall_inventory::PodmanSetup;
use rustix::fs::{Mode, OFlags, fstatfs, open as open_fd};
use rustix::process::getppid;
use serde::Deserialize;

use crate::linux::managed::{MANAGED, require};
use crate::linux::peer::{Identity, identity, open, trusted};
use crate::linux::store::read;
use crate::linux::{Error, ROOT};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Launcher {
    unit: String,
    invocation: String,
    parent_pid: i32,
    listener_pidfd: u32,
    socket_fd: u32,
    group_fd: u32,
    config_fd: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reservation {
    fd: u32,
    identity: Identity,
    placeholder: Identity,
}

pub(super) struct RetainedNamespace {
    file: File,
    placeholder: File,
    path: String,
}

impl RetainedNamespace {
    pub(super) fn path(&self) -> &str {
        &self.path
    }

    pub(super) fn view(&self) -> Result<(&str, Identity), Error> {
        Ok((self.path(), self.identity()?))
    }

    pub(super) fn identity(&self) -> Result<Identity, Error> {
        Ok(identity(&self.file.metadata()?))
    }
}

fn hex(value: &str, n: usize) -> bool {
    value.len() == n
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        && value.bytes().any(|c| c != b'0')
}

impl Launcher {
    pub(super) fn supervisor(&self) -> i32 {
        self.parent_pid
    }

    pub(super) fn validate(&self) -> Result<(), Error> {
        require(
            self.unit
                .strip_prefix("pd137api")
                .and_then(|s| s.strip_suffix(".service"))
                .is_some_and(|s| hex(s, 16))
                && hex(&self.invocation, 32)
                && self.parent_pid > 1,
        )
    }

    pub(super) fn retain_network(
        &self,
        setup: &PodmanSetup,
        config: &File,
        approved: &Reservation,
    ) -> Result<RetainedNamespace, Error> {
        super::guard_nonce(&setup.slice)?;
        let uid = setup.uid;
        let token = &setup.slice["palladium".len()..setup.slice.len() - ".slice".len()];
        let path = format!("{ROOT}/netns/{uid}/{token}/net");
        self.custody(setup, config)?;
        let descriptor = format!("/proc/{}/fd/{}", self.parent_pid, approved.fd);
        // Resolve only the approved descriptor in the authenticated supervisor.
        let file: File =
            open_fd(&descriptor, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?.into();
        let placeholder = open(&path, OFlags::PATH)?;
        const NSFS_MAGIC: u32 = 0x6e73_6673;
        require(
            i128::from(fstatfs(&file)?.f_type) == i128::from(NSFS_MAGIC)
                && approved.identity == identity(&file.metadata()?)
                && approved.identity != identity(&fs::metadata("/proc/self/ns/net")?),
        )?;
        let network = RetainedNamespace {
            file,
            placeholder,
            path,
        };
        self.check_network(approved, &network)?;
        Ok(network)
    }

    pub(super) fn check_network(
        &self,
        approved: &Reservation,
        network: &RetainedNamespace,
    ) -> Result<(), Error> {
        let descriptor = format!("/proc/{}/fd/{}", self.parent_pid, approved.fd);
        let host = open(network.path(), OFlags::PATH)?.metadata()?;
        require(
            approved.placeholder == identity(&network.placeholder.metadata()?)
                && approved.placeholder == identity(&host)
                && host.is_file()
                && host.uid() == 0
                && host.gid() == 0
                && host.mode() & 0o7777 == 0o444
                && host.nlink() == 1
                && host.len() == 0
                && approved.identity == network.identity()?
                && approved.identity == identity(&fs::metadata(&descriptor)?)
                && fs::read_link(&descriptor)?.as_os_str()
                    == format!("net:[{}]", approved.identity[1]).as_str(),
        )
    }

    fn properties(&self, bytes: &[u8], pid: i32) -> Result<(), Error> {
        let mut lines = std::str::from_utf8(bytes)
            .map_err(|_| Error::Peer)?
            .lines()
            .collect::<Vec<_>>();
        lines.sort_unstable();
        require(
            lines
                == [
                    "ActiveState=active",
                    "Delegate=no",
                    &format!("InvocationID={}", self.invocation),
                    &format!("MainPID={pid}"),
                    "PAMName=",
                ],
        )
    }

    pub(super) fn service(&self, pid: i32) -> Result<(), Error> {
        self.validate()?;
        for path in ["/usr/bin/timeout", "/usr/bin/systemctl"] {
            require(trusted(path)?.is_file())?;
        }
        let mut command = Command::new("/usr/bin/timeout")
            .env_clear()
            .current_dir("/")
            .args([
                "--kill-after=1",
                "5",
                "/usr/bin/systemctl",
                "--system",
                "--no-pager",
                "show",
                &self.unit,
                "--all",
                "--property=MainPID,ActiveState,Delegate,PAMName,InvocationID",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut bytes = Vec::new();
        let result = command
            .stdout
            .take()
            .ok_or(Error::Peer)?
            .take(1025)
            .read_to_end(&mut bytes);
        let status = command.wait()?;
        require(status.success() && result? <= 1024)?;
        self.properties(&bytes, pid)
    }

    pub(super) fn custody(&self, setup: &PodmanSetup, config: &File) -> Result<(), Error> {
        let pid = self.parent_pid;
        let parent = format!("/proc/{pid}");
        require(
            getppid().is_some_and(|p| p.as_raw_nonzero().get() == pid)
                && fs::metadata(&parent)?.uid() == 0,
        )?;
        let fd = |n| format!("{parent}/fd/{n}");
        let socket = fs::metadata(fd(self.socket_fd))?;
        require(
            [socket.dev(), socket.ino()] == [setup.socket.0, setup.socket.1]
                && (socket.ctime(), socket.ctime_nsec()) == (setup.socket.2, setup.socket.3)
                && identity(&fs::metadata(fd(self.group_fd))?) == setup.parent
                && identity(&fs::metadata(fd(self.config_fd))?) == identity(&config.metadata()?)
                && fs::read_link(fd(self.listener_pidfd))?.as_os_str() == "anon_inode:[pidfd]",
        )?;
        let info = read(
            &open(
                &format!("{parent}/fdinfo/{}", self.listener_pidfd),
                OFlags::RDONLY,
            )?,
            4096,
        )?;
        let expected = format!("Pid:\t{}", setup.pid);
        require(
            info.split(|c| *c == b'\n')
                .any(|line| line == expected.as_bytes()),
        )
    }
}

pub(super) fn path(uid: u32) -> String {
    format!("{ROOT}/{uid}.podman.conf")
}

pub(super) fn config(uid: u32) -> Result<File, Error> {
    let file = open(&path(uid), OFlags::RDONLY | OFlags::NONBLOCK)?;
    let meta = file.metadata()?;
    require(
        meta.uid() == 0
            && meta.gid() == 0
            && meta.mode() & 0o7777 == 0o644
            && meta.nlink() == 1
            && meta.is_file(),
    )?;
    let expected = format!(
        "[engine]\nruntime = \"{MANAGED}\"\n[engine.platform_to_oci_runtime]\n\"linux/amd64\" = \"{MANAGED}\"\n"
    );
    require(read(&file, 1024)? == expected.as_bytes())?;
    Ok(file)
}

fn launch_profile(uid: u32, args: &[u8], env: &[u8]) -> Result<(), Error> {
    let configured = format!("CONTAINERS_CONF={}", path(uid));
    let runtime = format!("--runtime={MANAGED}");
    let address = format!("unix:///run/user/{uid}/podman/podman.sock");
    require(
        args.split(|b| *b == 0).skip(1).eq([
            runtime.as_bytes(),
            b"system",
            b"service",
            b"--time=0",
            address.as_bytes(),
            b"",
        ]) && env
            .split(|b| *b == 0)
            .filter(|s| s.starts_with(b"CONTAINERS_CONF"))
            .eq([configured.as_bytes()]),
    )
}

pub(super) fn verify(setup: &PodmanSetup) -> Result<(), Error> {
    let proc_file = |name: &str| {
        read(
            &open(&format!("/proc/{}/{name}", setup.pid), OFlags::RDONLY)?,
            16 * 1024,
        )
    };
    launch_profile(setup.uid, &proc_file("cmdline")?, &proc_file("environ")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_launch_configuration_only() {
        let args = format!(
            "/usr/bin/podman\0--runtime={MANAGED}\0system\0service\0--time=0\0unix:///run/user/1141/podman/podman.sock\0"
        );
        let env = format!("CONTAINERS_CONF={}\0", path(1141));
        let check = |a: &str, e: &str| launch_profile(1141, a.as_bytes(), e.as_bytes());
        check(&args, &env).unwrap();
        assert!(check(&args.replace("system", "--module=test\0system"), &env).is_err());
        assert!(check(&args.replace(MANAGED, "crun"), &env).is_err());
        assert!(check(&args, &format!("{env}CONTAINERS_CONF_OVERRIDE=/other\0")).is_err());
        assert!(check(&args, &format!("{env}{env}")).is_err());
        assert!(check(&args, &env.replace("1141", "1142")).is_err());
    }

    #[test]
    fn exact_current_custodian_service() {
        let launch = Launcher {
            unit: "pd137api1111111111111111.service".into(),
            invocation: "a".repeat(32),
            parent_pid: 100,
            listener_pidfd: 3,
            socket_fd: 4,
            group_fd: 5,
            config_fd: 6,
        };
        launch.validate().unwrap();
        let exact = format!(
            "Delegate=no\nPAMName=\nInvocationID={}\nMainPID=23\nActiveState=active\n",
            launch.invocation
        );
        launch.properties(exact.as_bytes(), 23).unwrap();
        assert!(launch.properties(exact.as_bytes(), 24).is_err());
        assert!(
            launch
                .properties(exact.replace("Delegate=no", "Delegate=yes").as_bytes(), 23)
                .is_err()
        );
        assert!(
            launch
                .properties(format!("{exact}PAMName=\n").as_bytes(), 23)
                .is_err()
        );
    }
}
