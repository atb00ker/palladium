use std::io::Read;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::linux::{Engine, Error, Plan};

#[derive(PartialEq, Eq, Debug)]
pub(crate) enum Operation {
    Install,
    SealRestore,
    EnrollRestore,
    RestoreGuard,
    SupervisedStart,
    Arm,
    Cancel,
    Retire,
    Create,
    Start,
    Cleanup,
}

pub(crate) fn command(path: &str) -> Command {
    let mut command = Command::new(path);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("HOME", "/root");
    command
}

// Only local inspection commands run here. Never forward runtime output or
// include the inspected environment or command in an error.
pub(crate) fn inspect(program: &str, args: &[&str]) -> Result<Value, Error> {
    const MAX: u64 = 2 * 1024 * 1024;
    let mut child = command("/usr/bin/timeout")
        .args(["--kill-after=1", "15", program])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut bytes = Vec::new();
    let result = child
        .stdout
        .take()
        .ok_or(Error::Runtime)?
        .take(MAX + 1)
        .read_to_end(&mut bytes);
    let status = child.wait()?;
    if !status.success() || result? as u64 > MAX {
        return Err(Error::Runtime);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Runtime)
}

pub(crate) const DOCKER_ROOT: &str = "/var/run/docker/runtime-runc/moby";
pub(crate) const ADAPTER_RUNTIME: &str = "/usr/lib/palladium/palladium-rootful";

impl Engine {
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Docker => "/usr/sbin/runc",
            Self::Podman => "/usr/bin/crun",
        }
    }

    pub(crate) fn runtime(self) -> Command {
        command(self.path())
    }
}

impl Plan {
    // Docker surfaces a runtime create failure through its fixed JSON log.
    // Never overwrite an existing runtime error or accept a caller's path.
    pub(crate) fn report(&self, error: &Error) {
        use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
        let Ok(file) = openat2(
            CWD,
            format!("{}/log.json", self.bundle()),
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        ) else {
            return;
        };
        let event = serde_json::json!({"level":"error","msg":format!("Palladium: {error}")});
        let _ = serde_json::to_writer(std::fs::File::from(file), &event);
    }

    pub(crate) fn bundle(&self) -> String {
        let id = &self.container_id;
        match self.engine {
            Engine::Docker => format!("/run/containerd/io.containerd.runtime.v2.task/moby/{id}"),
            Engine::Podman => {
                format!("/var/lib/containers/storage/overlay-containers/{id}/userdata")
            }
        }
    }

    fn runtime_args<'a>(&self, args: &'a [String]) -> Result<&'a [String], Error> {
        if self.engine == Engine::Podman {
            return Ok(args);
        }
        let log = format!("{}/log.json", self.bundle());
        let prefix = ["--root", DOCKER_ROOT, "--log", &log, "--log-format", "json"];
        if args.len() < prefix.len() || args[..prefix.len()] != prefix {
            return Err(Error::Operation);
        }
        Ok(&args[prefix.len()..])
    }

    pub(crate) fn operation(&self, args: &[String]) -> Result<Operation, Error> {
        let (id, options) = args.split_last().ok_or(Error::Operation)?;
        if *id != self.container_id {
            return Err(Error::Operation);
        }
        if options == ["install"] {
            return Ok(Operation::Install);
        }
        if options == ["seal-restore"] {
            return Ok(Operation::SealRestore);
        }
        if options == ["enroll-restore"] {
            return Ok(Operation::EnrollRestore);
        }
        if options == ["restore-guard"] {
            return Ok(Operation::RestoreGuard);
        }
        if options == ["supervised-start"] {
            return Ok(Operation::SupervisedStart);
        }
        if options == ["arm"] {
            return Ok(Operation::Arm);
        }
        if options == ["cancel"] {
            return Ok(Operation::Cancel);
        }
        if options == ["retire"] {
            return Ok(Operation::Retire);
        }
        let options = self.runtime_args(options)?;
        let bundle = self.bundle();
        let pidfile = match self.engine {
            Engine::Docker => format!("{bundle}/init.pid"),
            Engine::Podman => {
                format!("/run/containers/storage/overlay-containers/{id}/userdata/pidfile")
            }
        };
        if options
            == [
                "--systemd-cgroup",
                "create",
                "--bundle",
                &bundle,
                "--pid-file",
                &pidfile,
            ]
        {
            return Ok(Operation::Create);
        }
        let start = match self.engine {
            Engine::Docker => options == ["--systemd-cgroup", "start"],
            Engine::Podman => options == ["start"],
        };
        if start {
            return Ok(Operation::Start);
        }
        if options == ["delete", "--force"]
            || options == ["--systemd-cgroup", "delete"]
            || options == ["delete"]
            || options == ["state"]
        {
            return Ok(Operation::Cleanup);
        }
        Err(Error::Operation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::fixture;

    #[test]
    fn restore_verbs_are_exact_administrator_operations() {
        let plan = fixture(Engine::Docker);
        for (verb, operation) in [
            ("seal-restore", Operation::SealRestore),
            ("enroll-restore", Operation::EnrollRestore),
            ("restore-guard", Operation::RestoreGuard),
            ("supervised-start", Operation::SupervisedStart),
        ] {
            let id = plan.container_id.as_str();
            let args = |words: &[&str]| {
                words
                    .iter()
                    .map(|word| String::from(*word))
                    .collect::<Vec<_>>()
            };
            assert_eq!(plan.operation(&args(&[verb, id])).unwrap(), operation);
            assert!(plan.operation(&args(&[verb, "--force", id])).is_err());
            assert!(plan.operation(&args(&[verb, "other"])).is_err());
        }
    }

    #[test]
    fn rejects_other_oci_commands_and_runtime_overrides() {
        let plan = fixture(Engine::Podman);
        let id = &plan.container_id;
        assert_eq!(
            plan.operation(&["start".into(), id.clone()]).unwrap(),
            Operation::Start
        );
        for words in [
            vec!["run", id],
            vec!["exec", id],
            vec!["restore", id],
            vec!["start", "other"],
            vec!["--root", "/other", "start", id],
            vec!["--systemd-cgroup", "create", "--preserve-fds", "1", id],
            vec!["create", "--bundle", "/tmp/other", id],
        ] {
            let args = words.into_iter().map(String::from).collect::<Vec<_>>();
            assert!(plan.operation(&args).is_err());
        }
    }

    #[test]
    fn requires_docker_root_and_exact_task_directory() {
        let plan = fixture(Engine::Docker);
        let mut args = vec![
            "--root".into(),
            DOCKER_ROOT.into(),
            "--log".into(),
            format!("{}/log.json", plan.bundle()),
            "--log-format".into(),
            "json".into(),
            "--systemd-cgroup".into(),
            "start".into(),
            plan.container_id.clone(),
        ];
        assert_eq!(plan.operation(&args).unwrap(), Operation::Start);
        for index in [1, 3, 5, 6, 7, 8] {
            let original = std::mem::replace(&mut args[index], "other".into());
            assert!(plan.operation(&args).is_err());
            args[index] = original;
        }
    }
}
