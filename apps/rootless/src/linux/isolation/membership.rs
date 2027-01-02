use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, pidfd_open};

use crate::linux::peer::{self, Identity, identity};
use crate::linux::store::Plan;
use crate::linux::{Engine, Error};

pub(super) fn verify(
    plan: &Plan,
    init: u32,
    netns: Identity,
    userns: Identity,
) -> Result<Option<Identity>, Error> {
    let uid = plan.owner_uid;
    let process = Path::new("/proc").join(init.to_string());
    let runtime = match plan.engine {
        Engine::Podman => Init::Podman,
        Engine::Docker => Init::Docker(DockerInit {
            userns,
            cgroup: format!(
                "0::/user.slice/user-{uid}.slice/user@{uid}.service/{}/docker-{}.scope\n",
                plan.slice(),
                plan.container_id
            ),
            executable: pin_executable(&process)?,
        }),
    };
    let membership = Membership {
        netns,
        init,
        runtime,
        uid,
    };
    membership.scan(Path::new("/proc"))?;
    match &membership.runtime {
        Init::Podman | Init::ReservedPodman => Ok(None),
        Init::Docker(leader) => {
            leader.verify(&process)?;
            Ok(Some(identity(&leader.executable.metadata()?)))
        }
    }
}

#[cfg(all(feature = "research-podman-create", debug_assertions))]
pub(in crate::linux) fn verify_reserved(netns: Identity, init: Option<u32>) -> Result<(), Error> {
    Membership {
        netns,
        init: init.unwrap_or(0),
        runtime: Init::ReservedPodman,
        uid: 0,
    }
    .scan(Path::new("/proc"))
}

enum Init {
    Podman,
    #[cfg_attr(
        not(any(test, all(feature = "research-podman-create", debug_assertions))),
        allow(dead_code)
    )]
    ReservedPodman,
    Docker(DockerInit),
}

struct DockerInit {
    userns: Identity,
    cgroup: String,
    executable: File,
}

// The verified, paused init may be running a private copy of runc.
// Hold its actual executable through the scan instead of matching a name.
fn pin_executable(task: &Path) -> Result<File, Error> {
    Ok(open(
        task.join("exe"),
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}

impl DockerInit {
    fn verify(&self, task: &Path) -> Result<(), Error> {
        if identity(&fs::metadata(task.join("ns/user"))?) != self.userns
            || fs::read(task.join("cgroup"))? != self.cgroup.as_bytes()
            || identity(&pin_executable(task)?.metadata()?)
                != identity(&self.executable.metadata()?)
        {
            return Err(Error::Placement("Docker init task identity"));
        }
        Ok(())
    }
}

struct Membership {
    netns: Identity,
    init: u32,
    runtime: Init,
    uid: u32,
}

fn missing(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
}

// A dead leader may leave live siblings. A process pidfd becomes readable only
// after the whole group has exited, even if procfs no longer lists its tasks.
fn group_exited(pid: u32) -> Result<bool, Error> {
    let pid = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Error::Placement("task group PID"))?;
    let handle = match pidfd_open(pid, PidfdFlags::empty()) {
        Err(Errno::SRCH) => return Ok(true),
        result => result?,
    };
    let mut watched = [PollFd::new(&handle, PollFlags::IN)];
    poll(
        &mut watched,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )?;
    Ok(watched[0].revents().contains(PollFlags::IN))
}

impl Membership {
    fn scan(&self, root: &Path) -> Result<(), Error> {
        let mut saw_init = false;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            match self.group(&entry.path(), pid) {
                Ok(()) => saw_init |= pid == self.init,
                Err(Error::Io(error))
                    if missing(&error) && pid != self.init && group_exited(pid)? => {}
                Err(error) => return Err(error),
            }
        }
        if self.init != 0 && !saw_init {
            return Err(Error::Placement("init task missing"));
        }
        Ok(())
    }

    fn group(&self, process: &Path, pid: u32) -> Result<(), Error> {
        let mut leader = false;
        for entry in fs::read_dir(process.join("task"))? {
            let entry = entry?;
            let tid = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
                .ok_or(Error::Placement("task ID"))?;
            leader |= tid == pid;
            self.task(process, pid, &entry.path(), tid)?;
        }
        if !leader && (pid == self.init || !group_exited(pid)?) {
            return Err(Error::Placement("incomplete task group"));
        }
        Ok(())
    }

    fn task(&self, process: &Path, pid: u32, task: &Path, tid: u32) -> Result<(), Error> {
        let network = match fs::metadata(task.join("ns/net")) {
            Ok(metadata) => identity(&metadata),
            // The thread's direct proc entry remains visible even if the group
            // leader exits and its task directory becomes unavailable.
            Err(error)
                if missing(&error)
                    && tid != pid
                    && !task.try_exists()?
                    && !process.with_file_name(tid.to_string()).try_exists()? =>
            {
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        if pid == self.init {
            if network != self.netns {
                return Err(Error::Placement("init task network namespace"));
            }
            return match &self.runtime {
                Init::Podman | Init::ReservedPodman if tid == pid => Ok(()),
                Init::Podman | Init::ReservedPodman => {
                    Err(Error::Placement("unexpected init task"))
                }
                Init::Docker(leader) => leader.verify(task),
            };
        }
        if network != self.netns {
            return Ok(());
        }
        if matches!(self.runtime, Init::ReservedPodman) {
            return Err(Error::Placement(
                "unexpected reserved network namespace member",
            ));
        }
        // Only the selected owner's known external forwarding helper may share
        // this namespace. Inspect the matching task as well as its leader.
        if !matches!(self.runtime, Init::Podman)
            || process.metadata()?.uid() != self.uid
            || task.metadata()?.uid() != self.uid
        {
            return Err(Error::Placement("network namespace member owner"));
        }
        let executable = identity(&fs::metadata(task.join("exe"))?);
        if executable != identity(&fs::metadata(process.join("exe"))?)
            || !["/usr/bin/pasta", "/usr/bin/slirp4netns"]
                .iter()
                .any(|path| {
                    peer::trusted(path)
                        .is_ok_and(|binary| binary.is_file() && identity(&binary) == executable)
                })
        {
            return Err(Error::Placement("network namespace member executable"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture {
        root: PathBuf,
        check: Membership,
        pid: u32,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let pid = std::process::id();
            let root = std::env::temp_dir().join(format!(
                "pd-membership-{pid}-{}",
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            let network = root.join("workload");
            fs::write(&network, b"").unwrap();
            fs::write(root.join("other"), b"").unwrap();
            let check = Membership {
                netns: identity(&network.metadata().unwrap()),
                init: pid + 1,
                runtime: Init::Podman,
                uid: root.metadata().unwrap().uid(),
            };
            let fixture = Self { root, check, pid };
            fixture.add_task(pid + 1, pid + 1, "workload");
            fixture
        }

        fn add_task(&self, pid: u32, tid: u32, network: &str) -> PathBuf {
            let path = self.root.join(format!("{pid}/task/{tid}"));
            fs::create_dir_all(path.join("ns")).unwrap();
            fs::hard_link(self.root.join(network), path.join("ns/net")).unwrap();
            path
        }

        fn docker(&mut self) -> PathBuf {
            let init = self.check.init;
            let process = self.root.join(init.to_string());
            let leader = process.join(format!("task/{init}"));
            let worker = self.add_task(init, init + 4, "workload");
            let cgroup = "0::/user.slice/user-1000.slice/user@1000.service/palladium123.slice/docker-abc.scope\n";
            let user = self.root.join("user");
            fs::write(&user, b"").unwrap();
            fs::write(process.join("exe"), b"").unwrap();
            for task in [&leader, &worker] {
                fs::hard_link(process.join("exe"), task.join("exe")).unwrap();
                fs::hard_link(&user, task.join("ns/user")).unwrap();
                fs::write(task.join("cgroup"), cgroup).unwrap();
            }
            self.check.runtime = Init::Docker(DockerInit {
                userns: identity(&user.metadata().unwrap()),
                cgroup: cgroup.to_owned(),
                executable: pin_executable(&process).unwrap(),
            });
            worker
        }

        fn scan(&self) -> Result<(), Error> {
            self.check.scan(&self.root)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn refuses_unknown_sibling() {
        let mut fixture = Fixture::new();
        let pid = fixture.pid;
        fixture.add_task(pid, pid, "other");
        fixture.add_task(pid, pid + 2, "other");
        fixture.scan().unwrap();
        let task = fixture.add_task(pid, pid + 3, "workload");
        let binary = fixture.root.join(format!("{pid}/exe"));
        fs::write(&binary, b"podman").unwrap();
        fs::hard_link(binary, task.join("exe")).unwrap();
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("network namespace member executable"))
        ));
        fixture.docker();
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("network namespace member owner"))
        ));
    }

    #[test]
    fn reserved_network_requires_empty_or_the_exact_init() {
        let mut fixture = Fixture::new();
        let init = fixture.check.init;
        fixture.check.runtime = Init::ReservedPodman;
        fixture.scan().unwrap();
        fixture.check.init = 0;
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement(
                "unexpected reserved network namespace member"
            ))
        ));
        fs::remove_dir_all(fixture.root.join(init.to_string())).unwrap();
        fixture.scan().unwrap();
        fixture.check.init = init;
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("init task missing"))
        ));
    }

    #[test]
    fn verifies_docker_threads() {
        let mut fixture = Fixture::new();
        let worker = fixture.docker();
        fixture.scan().unwrap();
        fs::write(
            worker.join("cgroup"),
            "0::/different.slice/docker-abc.scope\n",
        )
        .unwrap();
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("Docker init task identity"))
        ));
    }

    #[test]
    fn rejects_other_process() {
        let mut fixture = Fixture::new();
        let worker = fixture.docker();
        let pid = fixture.pid;
        let outside = fixture.add_task(pid, pid, "workload");
        for name in ["exe", "ns/user", "cgroup"] {
            fs::hard_link(worker.join(name), outside.join(name)).unwrap();
        }
        fs::hard_link(worker.join("exe"), fixture.root.join(format!("{pid}/exe"))).unwrap();
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("network namespace member owner"))
        ));
    }

    #[test]
    fn refuses_task_replacement() {
        for name in ["exe", "ns/user", "ns/net"] {
            let mut fixture = Fixture::new();
            let worker = fixture.docker();
            let path = worker.join(name);
            fs::remove_file(&path).unwrap();
            fs::write(path, b"").unwrap();
            assert!(matches!(fixture.scan(), Err(Error::Placement(_))), "{name}");
        }
    }

    #[test]
    fn refuses_unknown_leader() {
        let fixture = Fixture::new();
        let pid = fixture.pid;
        let leader = fixture.add_task(pid, pid, "workload");
        fixture.add_task(pid, pid + 2, "other");
        let binary = fixture.root.join(format!("{pid}/exe"));
        fs::write(&binary, b"podman").unwrap();
        fs::hard_link(binary, leader.join("exe")).unwrap();
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("network namespace member executable"))
        ));
    }

    #[test]
    fn refuses_extra_init_task() {
        let fixture = Fixture::new();
        fixture.add_task(fixture.check.init, fixture.pid + 2, "workload");
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("unexpected init task"))
        ));
    }

    #[test]
    fn requires_init_task() {
        let fixture = Fixture::new();
        fs::remove_dir_all(fixture.root.join(fixture.check.init.to_string())).unwrap();
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("init task missing"))
        ));
    }

    #[test]
    fn refuses_incomplete_group() {
        let fixture = Fixture::new();
        let group = fixture.root.join(fixture.pid.to_string());
        fs::create_dir(&group).unwrap();
        assert!(fixture.scan().is_err());
        fs::create_dir(group.join("task")).unwrap();
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("incomplete task group"))
        ));
        fixture.add_task(fixture.pid, fixture.pid + 2, "other");
        assert!(matches!(
            fixture.scan(),
            Err(Error::Placement("incomplete task group"))
        ));
    }

    #[test]
    fn confirms_group_exit() {
        let fixture = Fixture::new();
        // This valid positive pid_t exceeds the Linux PID allocation limit.
        let absent = i32::MAX;
        fs::create_dir(fixture.root.join(absent.to_string())).unwrap();
        fixture.scan().unwrap();
    }

    #[test]
    fn confirms_task_exit() {
        let fixture = Fixture::new();
        let pid = fixture.pid;
        let tid = pid + 2;
        let process = fixture.root.join(pid.to_string());
        let task = fixture.add_task(pid, tid, "other");
        let inspect = || fixture.check.task(&process, pid, &task, tid);
        fs::remove_file(task.join("ns/net")).unwrap();
        assert!(inspect().is_err());
        fs::create_dir(fixture.root.join(tid.to_string())).unwrap();
        fs::remove_dir_all(&task).unwrap();
        assert!(inspect().is_err());
        fs::remove_dir(fixture.root.join(tid.to_string())).unwrap();
        inspect().unwrap();
    }
}
