use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use rustix::fs::OFlags;

use crate::linux::peer;
use crate::linux::protocol::{Channel, Frame, Reply, State};
use crate::linux::{Engine, Error, ROOT, full_id, owner};

pub(crate) struct Runtime<'a> {
    pub(crate) engine: Engine,
    pub(crate) uid: u32,
    pub(crate) home: &'a str,
    pub(crate) id: &'a str,
}

fn copy_up_alias(alias: &str) -> bool {
    !alias.is_empty() && alias.len() <= 20 && alias.bytes().all(|byte| byte.is_ascii_digit())
}

#[derive(Debug, Eq, PartialEq)]
enum Phase {
    Create,
    Start,
    Cleanup,
}

impl Engine {
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Docker => "/usr/sbin/runc",
            Self::Podman => "/usr/bin/crun",
        }
    }
}

impl Runtime<'_> {
    pub(crate) fn user_run(&self) -> String {
        format!("/run/user/{}", self.uid)
    }

    fn docker_root(&self) -> String {
        format!("{}/docker/runtime-runc/moby", self.user_run())
    }

    pub(crate) fn bundle(&self) -> String {
        match self.engine {
            Engine::Docker => format!(
                "{}/docker/containerd/daemon/io.containerd.runtime.v2.task/moby/{}",
                self.user_run(),
                self.id,
            ),
            Engine::Podman => format!(
                "{}/.local/share/containers/storage/overlay-containers/{}/userdata",
                self.home, self.id
            ),
        }
    }

    /// RootlessKit's copy-up reports a mount alias with a generated numeric component.
    /// The suffix must still be the exact owner and workload bundle.
    pub(crate) fn accepts_bundle(&self, path: &str) -> bool {
        let expected = self.bundle();
        if path == expected {
            return true;
        }
        let Some((alias, suffix)) = path
            .strip_prefix("/run/.ro")
            .and_then(|path| path.split_once('/'))
        else {
            return false;
        };
        self.engine == Engine::Docker
            && copy_up_alias(alias)
            && Some(suffix) == expected.strip_prefix("/run/")
    }

    pub(crate) fn pidfile(&self, bundle: &str) -> String {
        match self.engine {
            Engine::Docker => format!("{bundle}/init.pid"),
            Engine::Podman => format!(
                "{}/containers/overlay-containers/{}/userdata/pidfile",
                self.user_run(),
                self.id
            ),
        }
    }

    fn command(&self, path: &str) -> Command {
        let runtime = self.user_run();
        let mut command = Command::new(path);
        command
            .env_clear()
            .env("HOME", self.home)
            .env("PATH", "/usr/sbin:/usr/bin")
            .env("XDG_RUNTIME_DIR", &runtime)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={runtime}/bus"),
            );
        command
    }

    fn phase(&self, args: &[&str]) -> Result<Phase, Error> {
        let options = if self.engine == Engine::Docker {
            let [
                "--root",
                root,
                "--log",
                log,
                "--log-format",
                "json",
                rest @ ..,
            ] = args
            else {
                return Err(Error::Operation);
            };
            if *root != self.docker_root()
                || !log
                    .strip_suffix("/log.json")
                    .is_some_and(|bundle| self.accepts_bundle(bundle))
            {
                return Err(Error::Operation);
            }
            rest
        } else {
            args
        };
        let (id, opts) = options.split_last().ok_or(Error::Operation)?;
        if *id != self.id {
            return Err(Error::Operation);
        }
        match opts {
            [
                "--systemd-cgroup",
                "create",
                "--bundle",
                bundle,
                "--pid-file",
                pidfile,
            ] if self.accepts_bundle(bundle) && *pidfile == self.pidfile(bundle) => {
                Ok(Phase::Create)
            }
            ["--systemd-cgroup", "start"] if self.engine == Engine::Docker => Ok(Phase::Start),
            ["start"] if self.engine == Engine::Podman => Ok(Phase::Start),
            ["delete"] | ["delete", "--force"] | ["--systemd-cgroup", "delete"] | ["state"] => {
                Ok(Phase::Cleanup)
            }
            _ => Err(Error::Operation),
        }
    }

    fn state(&self) -> Result<State, Error> {
        const MAX_STATE: u64 = 8192;
        let mut command = self.command("/usr/bin/timeout");
        command.args(["--kill-after=1", "10", self.engine.path()]);
        if self.engine == Engine::Docker {
            command.args(["--root", &self.docker_root()]);
        }
        let mut child = command
            .args(["state", self.id])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut bytes = Vec::new();
        let read = child
            .stdout
            .take()
            .ok_or(Error::Runtime)?
            .take(MAX_STATE + 1)
            .read_to_end(&mut bytes);
        let status = child.wait()?;
        if !status.success() || read? as u64 > MAX_STATE {
            return Err(Error::Runtime);
        }
        let state: State =
            serde_json::from_slice(&bytes).map_err(|_| Error::Placement("OCI state"))?;
        if state.id != self.id
            || state.status != "created"
            || state.pid <= 1
            || !self.accepts_bundle(&state.bundle)
        {
            return Err(Error::Placement("OCI state"));
        }
        Ok(state)
    }

    fn admission(&self) -> Result<Channel, Error> {
        let directory_path = if fs::symlink_metadata(ROOT)?.is_symlink() {
            let link = fs::read_link(ROOT)?;
            let alias = link
                .to_str()
                .and_then(|path| path.strip_prefix(".ro"))
                .and_then(|path| path.strip_suffix("/palladium-rootless"))
                .filter(|alias| self.engine == Engine::Docker && copy_up_alias(alias))
                .ok_or(Error::Peer)?;
            format!("/run/.ro{alias}/palladium-rootless")
        } else {
            ROOT.to_owned()
        };
        let path = format!("{directory_path}/{}.sock", self.uid);
        self.connect_admission(&directory_path, &path)
    }

    fn connect_admission(&self, directory_path: &str, path: &str) -> Result<Channel, Error> {
        let directory = peer::open(directory_path, OFlags::PATH | OFlags::DIRECTORY)?.metadata()?;
        let socket = peer::open(path, OFlags::PATH)?.metadata()?;
        // The rootless user namespace maps the root-owned host socket to overflowuid.
        let root_seen = if rustix::process::getuid().is_root() {
            fs::read_to_string("/proc/sys/kernel/overflowuid")?
                .trim()
                .parse()
                .map_err(|_| Error::Peer)?
        } else {
            0
        };
        if !directory.is_dir()
            || directory.uid() != root_seen
            || directory.mode() & 0o022 != 0
            || !socket.file_type().is_socket()
            || socket.uid() != root_seen
        {
            return Err(Error::Peer);
        }
        let channel = Channel::connect(path)?;
        if channel.credential.uid.as_raw() != root_seen
            || peer::identity(&peer::open(path, OFlags::PATH)?.metadata()?)
                != peer::identity(&socket)
        {
            return Err(Error::Peer);
        }
        Ok(channel)
    }

    fn wrap(&self, args: &[&str]) -> Result<(), Error> {
        let phase = self.phase(args)?;
        let mut command = self.command(self.engine.path());
        command.args(args);
        if phase == Phase::Cleanup {
            return Err(command.exec().into());
        }
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        if self.engine == Engine::Podman && self.is_managed_copy()? {
            return self.managed_callback(phase, command);
        }
        crate::linux::managed::require_manual_wrapper()?;
        let channel = self.admission()?;
        if phase == Phase::Start {
            channel.send(&Frame::Start {
                state: self.state()?,
            })?;
            require_reply(&channel, Reply::Go)?;
            return Err(command.exec().into());
        }
        let bundle = match self.engine {
            Engine::Docker => std::env::current_dir()?
                .into_os_string()
                .into_string()
                .map_err(|_| Error::Isolation)?,
            Engine::Podman => self.bundle(),
        };
        if !self.accepts_bundle(&bundle) {
            return Err(Error::Isolation);
        }
        channel.send(&Frame::Create {
            id: self.id.to_owned(),
            bundle,
        })?;
        require_reply(&channel, Reply::Create)?;
        if !command.status()?.success() {
            return Err(Error::Runtime);
        }
        channel.send(&Frame::Created {
            state: self.state()?,
        })?;
        require_reply(&channel, Reply::Created)
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    fn is_managed_copy(&self) -> Result<bool, Error> {
        use crate::linux::{WRAPPER, managed::MANAGED};

        let managed = match peer::open(MANAGED, OFlags::PATH) {
            Ok(file) => peer::identity(&file.metadata()?),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let running = peer::identity(&fs::metadata("/proc/self/exe")?);
        Ok(running == managed
            && running != peer::identity(&peer::open(WRAPPER, OFlags::PATH)?.metadata()?))
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    fn managed_callback(&self, phase: Phase, mut command: Command) -> Result<(), Error> {
        use crate::linux::managed::podman::{ManagedStart, probe_path, start_path};

        let present = |path: &str| match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(Error::from(error)),
        };
        let start = start_path(self.uid);
        if !present(&start)? {
            return if phase == Phase::Create {
                self.report_managed_callback()
            } else {
                Err(Error::Approval)
            };
        }
        if present(&probe_path(self.uid))? {
            return Err(Error::Approval);
        }
        let channel = self.connect_admission(ROOT, &start)?;
        let send = |frame| {
            channel.send(&ManagedStart {
                managed_start: frame,
            })
        };
        let reply = |expected| {
            if channel.receive::<ManagedStart<Reply>>()?.managed_start != expected {
                return Err(Error::Approval);
            }
            Ok(())
        };
        if phase == Phase::Start {
            send(Frame::Start {
                state: self.state()?,
            })?;
            reply(Reply::Go)?;
            return Err(command.exec().into());
        }
        send(Frame::Create {
            id: self.id.to_owned(),
            bundle: self.bundle(),
        })?;
        reply(Reply::Create)?;
        if !command.status()?.success() {
            return Err(Error::Runtime);
        }
        send(Frame::Created {
            state: self.state()?,
        })?;
        reply(Reply::Created)
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    fn report_managed_callback(&self) -> Result<(), Error> {
        let path = crate::linux::managed::podman::probe_path(self.uid);
        if let Ok(channel) = self.connect_admission(ROOT, &path) {
            channel.send(&Frame::Create {
                id: self.id.to_owned(),
                bundle: self.bundle(),
            })?;
            // Keep the peer live while the host observes it. This path can only refuse.
            let _ = channel.receive::<Reply>();
        }
        Err(Error::Approval)
    }
}

fn require_reply(channel: &Channel, expected: Reply) -> Result<(), Error> {
    if channel.receive::<Reply>()? == expected {
        Ok(())
    } else {
        Err(Error::Approval)
    }
}

fn caller() -> Result<u32, Error> {
    let uid = rustix::process::getuid().as_raw();
    let host = if uid == 0 {
        let map = fs::read_to_string("/proc/self/uid_map")?;
        let fields: Vec<_> = map
            .lines()
            .next()
            .ok_or(Error::Peer)?
            .split_whitespace()
            .collect();
        let ["0", host, "1"] = fields.as_slice() else {
            return Err(Error::Peer);
        };
        host.parse().map_err(|_| Error::Peer)?
    } else {
        uid
    };
    owner(host).then_some(host).ok_or(Error::Peer)
}

pub(crate) fn wrap(args: &[&str]) -> Result<(), Error> {
    if std::env::var_os("LISTEN_FDS").is_some() {
        return Err(Error::Isolation);
    }
    let uid = caller()?;
    // The start phase can arrive with an empty environment from conmon.
    let accounts = fs::read_to_string("/etc/passwd")?;
    let home = accounts
        .lines()
        .find_map(|account| {
            let fields: Vec<_> = account.split(':').collect();
            let [_, _, account_uid, _, _, home, _] = fields.as_slice() else {
                return None;
            };
            (account_uid.parse::<u32>().ok() == Some(uid) && home.starts_with("/home/"))
                .then_some(*home)
        })
        .ok_or(Error::Peer)?;
    let engine = if matches!(args.first(), Some(&"--root" | &"features")) {
        Engine::Docker
    } else {
        Engine::Podman
    };
    let runtime = Runtime {
        engine,
        uid,
        home,
        id: args.last().copied().ok_or(Error::Operation)?,
    };
    if args == ["features"] {
        return Err(runtime.command(engine.path()).arg("features").exec().into());
    }
    if !full_id(runtime.id) {
        return Err(Error::Operation);
    }
    runtime.wrap(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_exact_scoped_docker_alias_only() {
        let runtime = Runtime {
            engine: Engine::Docker,
            uid: 1000,
            home: "/home/member",
            id: "a",
        };
        let canonical = runtime.bundle();
        let suffix = canonical.strip_prefix("/run/").unwrap();
        assert!(runtime.accepts_bundle(&canonical));
        assert!(runtime.accepts_bundle(&format!("/run/.ro128/{suffix}")));
        for bad in ["/run/.ro", "/run/.ro12x", "/tmp/.ro12", "/run/.ro12/.."] {
            assert!(!runtime.accepts_bundle(&format!("{bad}/{suffix}")));
        }
        assert!(!runtime.accepts_bundle(&canonical.replace("/1000/", "/1001/")));
    }

    #[test]
    fn forbids_fd_passing_and_runtime_exec_arguments() {
        let runtime = Runtime {
            engine: Engine::Podman,
            uid: 1000,
            home: "/home/member",
            id: "a",
        };
        assert_eq!(runtime.phase(&["start", "a"]).unwrap(), Phase::Start);
        assert!(runtime.phase(&["exec", "a", "/bin/sh"]).is_err());
        assert!(
            runtime
                .phase(&["--preserve-fds", "1", "start", "a"])
                .is_err()
        );
        assert!(runtime.phase(&["start", "b"]).is_err());
    }
}
