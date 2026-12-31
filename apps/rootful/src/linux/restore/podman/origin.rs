//! Only a dedicated system service may own a launch. The visible flag correlates
//! calls but cannot identify either the supervisor or the detached conmon.
mod profile;

use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::process::Stdio;

use rustix::fd::OwnedFd;
use rustix::fs::{OFlags, fstatfs};
use rustix::process::getppid;
use serde::{Deserialize, Serialize};

use crate::linux::restore::pidfd::{alive, pin};
use crate::linux::runtime::{self, ADAPTER_RUNTIME};
use crate::linux::{Error, store};

pub(super) use crate::linux::restore::podman::origin::profile::StopCause;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    StopOnOwnerDeath,
}

pub(super) const PODMAN: &str = "/usr/bin/podman";
pub(super) const CONMON: &str = "/usr/bin/conmon";
pub(super) type Identity = (u64, u64);

pub(super) fn trusted(path: &str) -> Result<Identity, Error> {
    let file = store::open(path, OFlags::PATH)?;
    let meta = file.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.mode() & 0o111 == 0 || !meta.is_file() {
        return Err(Error::Approval);
    }
    Ok(store::identity(&file)?)
}

pub(super) fn identity(path: &str) -> Result<Identity, Error> {
    let meta = fs::metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

fn scope(id: &str) -> String {
    format!("/system.slice/palladium-podman-{id}.service")
}

fn members(text: &str, expected: &[u32]) -> Result<(), Error> {
    if text.lines().count() != expected.len()
        || !expected
            .iter()
            .all(|pid| text.lines().any(|line| line == pid.to_string()))
    {
        return Err(Error::Approval);
    }
    Ok(())
}

pub(super) fn check_members(id: &str, expected: &[u32]) -> Result<(), Error> {
    let text = fs::read_to_string(format!("/sys/fs/cgroup{}/cgroup.procs", scope(id)))?;
    members(&text, expected)
}

fn controller(id: &str) -> Result<File, Error> {
    let path = format!("/sys/fs/cgroup{}", scope(id));
    let group = store::open(&path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    if i128::from(fstatfs(&group).map_err(std::io::Error::from)?.f_type) != 0x63677270
        || !fs::read_to_string(format!("{path}/cgroup.stat"))?
            .lines()
            .any(|line| line == "nr_descendants 0")
    {
        return Err(Error::Approval);
    }
    for file in [
        "",
        "/cgroup.procs",
        "/cgroup.threads",
        "/cgroup.subtree_control",
    ] {
        let meta = store::open(&format!("{path}{file}"), OFlags::PATH)?.metadata()?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(Error::Approval);
        }
    }
    Ok(group)
}

fn service(id: &str, pid: u32) -> Result<String, Error> {
    properties(id, pid, &service_output(id, "")?)
}

fn service_output(id: &str, extra: &str) -> Result<String, Error> {
    let result = runtime::command("/usr/bin/timeout")
        .args([
            "--kill-after=1",
            "5",
            "/usr/bin/systemctl",
            "show",
            "--all",
            &format!("--property=ActiveState,ControlPID,MainPID,Delegate,Type,RemainAfterExit,Restart,ControlGroup,InvocationID{extra}"),
            "--",
            &format!("palladium-podman-{id}.service"),
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !result.status.success() || result.stdout.len() > 1024 {
        return Err(Error::Approval);
    }
    String::from_utf8(result.stdout).map_err(|_| Error::Approval)
}

fn exited(id: &str, pid: u32, text: &str) -> Result<String, Error> {
    let expected = [
        "SubState=exited",
        "Result=success",
        "ExecMainStatus=0",
        &format!("ExecMainPID={pid}"),
    ];
    let other: Vec<_> = text
        .lines()
        .filter(|line| !expected.contains(line))
        .collect();
    if text.lines().count() != other.len() + expected.len()
        || !expected
            .iter()
            .all(|field| text.lines().any(|line| line == *field))
    {
        return Err(Error::Approval);
    }
    properties(id, 0, &other.join("\n"))
}

fn valid_invocation(value: &str) -> bool {
    value.len() == 32
        && !value.bytes().all(|byte| byte == b'0')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn properties(id: &str, pid: u32, text: &str) -> Result<String, Error> {
    let invocation = text
        .lines()
        .find_map(|line| line.strip_prefix("InvocationID="))
        .filter(|value| valid_invocation(value))
        .ok_or(Error::Approval)?;
    let expected = [
        "Type=exec",
        "ActiveState=active",
        "ControlPID=0",
        "RemainAfterExit=yes",
        "Restart=no",
        "Delegate=no",
        &format!("MainPID={pid}"),
        &format!("ControlGroup={}", scope(id)),
    ];
    if text.lines().count() != expected.len() + 1
        || !expected
            .iter()
            .all(|value| text.lines().any(|line| line == *value))
    {
        return Err(Error::Approval);
    }
    Ok(invocation.to_owned())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Process {
    pub(super) pid: u32,
    directory: Identity,
}

impl Process {
    pub(super) fn observe(pid: u32) -> Result<Self, Error> {
        if pid <= 1 {
            return Err(Error::Approval);
        }
        let proc = store::open(&format!("/proc/{pid}"), OFlags::PATH | OFlags::DIRECTORY)?;
        if proc.metadata()?.uid() != 0 {
            return Err(Error::Approval);
        }
        Ok(Self {
            pid,
            directory: store::identity(&proc)?,
        })
    }

    fn verify(&self, id: &str, path: &str) -> Result<(), Error> {
        let base = format!("/proc/{}", self.pid);
        for namespace in ["user", "pid", "cgroup"] {
            if identity(&format!("{base}/ns/{namespace}"))?
                != identity(&format!("/proc/1/ns/{namespace}"))?
            {
                return Err(Error::Approval);
            }
        }
        let status = fs::read_to_string(format!("{base}/status"))?;
        if !status
            .lines()
            .any(|line| line.split_whitespace().eq(["Uid:", "0", "0", "0", "0"]))
            || Self::observe(self.pid)? != *self
            || identity(&format!("{base}/exe"))? != trusted(path)?
            || fs::read_to_string(format!("{base}/cgroup"))? != format!("0::{}\n", scope(id))
        {
            return Err(Error::Approval);
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Controller {
    pub(super) owner: Process,
    group: Identity,
    invocation: String,
}

impl Controller {
    pub(super) fn valid_record(&self) -> bool {
        self.owner.pid > 1
            && self.owner.directory.1 != 0
            && self.group.1 != 0
            && valid_invocation(&self.invocation)
    }

    // The local Podman child has exited. The live supervisor and the
    // conmon recorded during create must be the only remaining members.
    pub(super) fn active_monitor(&self, id: &str, monitor: Process) -> Result<(), Error> {
        if self.owner.pid != std::process::id() || monitor.pid == self.owner.pid {
            return Err(Error::Approval);
        }
        monitor.verify(id, CONMON)?;
        check_members(id, &[self.owner.pid, monitor.pid])
    }

    pub(super) fn completed(&self, id: &str, monitor: Process) -> Result<(), Error> {
        let text = service_output(id, ",ExecMainPID,ExecMainStatus,Result,SubState")?;
        if exited(id, self.owner.pid, &text)? != self.invocation
            || store::identity(&controller(id)?)? != self.group
        {
            return Err(Error::Approval);
        }
        monitor.verify(id, CONMON)?;
        check_members(id, &[monitor.pid])
    }

    pub(super) fn claim(id: &str, boot: &str, mode: Option<Mode>) -> Result<(Self, File), Error> {
        let owner = Process::observe(std::process::id())?;
        let group = controller(id)?;
        let result = Self {
            owner,
            group: store::identity(&group)?,
            invocation: Self::active_invocation(id, boot, owner.pid, mode)?,
        };
        result.verify(id, boot, mode)?;
        result.exclusive(id)?;
        Ok((result, group))
    }

    pub(super) fn exclusive(&self, id: &str) -> Result<(), Error> {
        check_members(id, &[self.owner.pid])
    }

    fn active_invocation(
        id: &str,
        boot: &str,
        pid: u32,
        mode: Option<Mode>,
    ) -> Result<String, Error> {
        match mode {
            Some(Mode::StopOnOwnerDeath) => profile::running(id, boot, pid),
            None => service(id, pid),
        }
    }

    fn verify_host(id: &str, process: Process) -> Result<(), Error> {
        process.verify(id, ADAPTER_RUNTIME)?;
        if !fs::read_to_string("/proc/self/uid_map")?
            .split_whitespace()
            .eq(["0", "0", "4294967295"])
        {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(super) fn verify(&self, id: &str, boot: &str, mode: Option<Mode>) -> Result<(), Error> {
        Self::verify_host(id, self.owner)?;
        if Self::active_invocation(id, boot, self.owner.pid, mode)? != self.invocation
            || store::identity(&controller(id)?)? != self.group
        {
            return Err(Error::Approval);
        }
        Process::observe(std::process::id())?.verify(id, ADAPTER_RUNTIME)
    }

    pub(super) fn stop_post(&self, id: &str, boot: &str) -> Result<StopCause, Error> {
        let control = std::process::id();
        if self.owner.pid == control || getppid().map(|pid| pid.as_raw_nonzero().get()) != Some(1) {
            return Err(Error::Approval);
        }
        Self::verify_host(id, Process::observe(control)?)?;
        let (invocation, cause) = profile::stopping(id, boot, self.owner.pid, control)?;
        if invocation != self.invocation || store::identity(&controller(id)?)? != self.group {
            return Err(Error::Approval);
        }
        check_members(id, &[control])?;
        Ok(cause)
    }
}

pub(super) struct Origin {
    supervisor: OwnedFd,
    child: OwnedFd,
    caller: OwnedFd,
    pub(super) parent: Process,
}

impl Origin {
    pub(super) fn pin(controller: &Controller, child: Process) -> Result<Self, Error> {
        let parent = Process::observe(
            getppid()
                .ok_or(Error::Approval)?
                .as_raw_nonzero()
                .get()
                .unsigned_abs(),
        )?;
        Ok(Self {
            supervisor: pin(controller.owner.pid)?,
            child: pin(child.pid)?,
            caller: pin(parent.pid)?,
            parent,
        })
    }

    pub(super) fn verify(
        &self,
        id: &str,
        owner: Process,
        child: Process,
        caller: &str,
        monitor: Option<Process>,
    ) -> Result<(), Error> {
        if getppid().map(|pid| pid.as_raw_nonzero().get().unsigned_abs()) != Some(self.parent.pid)
            || (caller == PODMAN && self.parent != child)
        {
            return Err(Error::Approval);
        }
        self.parent.verify(id, caller)?;
        child.verify(id, PODMAN)?;
        let status = fs::read_to_string(format!("/proc/{}/status", child.pid))?;
        if !status
            .lines()
            .any(|line| line == format!("PPid:\t{}", owner.pid))
        {
            return Err(Error::Approval);
        }
        let mut expected = vec![owner.pid, child.pid, std::process::id()];
        if let Some(process) = monitor {
            process.verify(id, CONMON)?;
            expected.push(process.pid);
        }
        check_members(id, &expected)?;
        alive(&self.supervisor)?;
        alive(&self.child)?;
        alive(&self.caller)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_service_members_fail_closed() {
        members("20\n10\n40\n30\n", &[10, 20, 30, 40]).unwrap();
        for changed in ["20\n10\n40\n30\n50\n", "10\n20\n30\n", "10\n20\n30\n30\n"] {
            assert!(members(changed, &[10, 20, 30, 40]).is_err());
        }
    }

    #[test]
    fn exited_service_must_have_a_successful_matching_main_process() {
        let text = format!(
            "Delegate=no\nActiveState=active\nControlPID=0\nType=exec\nMainPID=0\nRemainAfterExit=yes\nRestart=no\nControlGroup={}\nInvocationID={}\nSubState=exited\nResult=success\nExecMainStatus=0\nExecMainPID=55\n",
            scope("id"),
            "a".repeat(32)
        );
        assert_eq!(exited("id", 55, &text).unwrap(), "a".repeat(32));
        for change in [
            text.replace("SubState=exited", "SubState=running"),
            text.replace("MainPID=0", "MainPID=55"),
            text.replace("ExecMainPID=55", "ExecMainPID=56"),
            text.replace("Result=success", "Result=signal"),
            text.replace("ExecMainStatus=0", "ExecMainStatus=1"),
            text.replace("Result=success", "SubState=exited"),
        ] {
            assert!(exited("id", 55, &change).is_err());
        }
    }

    #[test]
    fn rejects_scope_drift() {
        let expected = format!(
            "Delegate=no\nActiveState=active\nControlPID=0\nType=exec\nMainPID=55\nRemainAfterExit=yes\nRestart=no\nControlGroup={}\nInvocationID={}\n",
            scope("id"),
            "a".repeat(32)
        );
        properties("id", 55, &expected).unwrap();
        for changed in [
            expected.replace("ActiveState=active", "ActiveState=deactivating"),
            expected.replace("ControlPID=0", "ControlPID=17"),
            expected.replace("Delegate=no", "Delegate=yes"),
            expected.replace("Type=exec", "Type=simple"),
            expected.replace("MainPID=55", "MainPID=56"),
            expected.replace("Restart=no", "Restart=always"),
            expected.replace("RemainAfterExit=yes", "RemainAfterExit=no"),
            expected.replace("system.slice", "user.slice"),
        ] {
            assert!(properties("id", 55, &changed).is_err());
        }
    }
}
