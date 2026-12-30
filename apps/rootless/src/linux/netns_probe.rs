//! Disposable guest probe. No broker path consumes its result.

mod present;
mod reservation;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::{Mode, OFlags, fstatfs, openat};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, geteuid, getuid, pidfd_open};
use serde::Deserialize;

use crate::linux::peer::{self, Identity, identity};
use crate::linux::store::read;
use crate::linux::{ROOT, owner};

const OPT_IN: &str = "/run/palladium-rootless/netns-diagnostic.json";
const CAT: &str = "/usr/bin/cat";
const NSFS_MAGIC: u32 = 0x6e73_6673;
const WAIT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    uid: u32,
    gid: u32,
    keeper: u32,
}

fn trusted_command(path: &str) -> Command {
    assert!(peer::trusted(path).unwrap().is_file());
    let mut command = Command::new(path);
    command.env_clear().current_dir("/");
    command
}

fn opt_in() -> Request {
    assert!(getuid().is_root() && geteuid().is_root());
    for kind in ["uid", "gid"] {
        let map = fs::read_to_string(format!("/proc/self/{kind}_map")).unwrap();
        assert!(map.split_whitespace().eq(["0", "0", "4294967295"]));
    }
    let guest = trusted_command("/usr/bin/systemd-detect-virt")
        .arg("--vm")
        .output()
        .unwrap();
    assert!(guest.status.success() && guest.stdout == b"qemu\n");
    assert!(peer::trusted(ROOT).unwrap().is_dir());
    let file = peer::open(OPT_IN, OFlags::RDONLY | OFlags::NONBLOCK).unwrap();
    let meta = file.metadata().unwrap();
    assert!(meta.is_file() && meta.uid() == 0 && meta.gid() == 0);
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let request: Request = serde_json::from_slice(&read(&file, 512).unwrap()).unwrap();
    assert!(owner(request.uid) && owner(request.gid) && request.keeper > 1);
    request
}

struct Process {
    path: String,
    dir: File,
    pidfd: OwnedFd,
}

impl Process {
    fn pin(pid: u32) -> Self {
        let path = format!("/proc/{pid}");
        let pid = Pid::from_raw(i32::try_from(pid).unwrap()).unwrap();
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).unwrap();
        let dir = peer::open(&path, OFlags::PATH | OFlags::DIRECTORY).unwrap();
        let process = Self { path, dir, pidfd };
        process.check();
        process
    }

    fn alive(&self) -> bool {
        let mut watched = [PollFd::new(&self.pidfd, PollFlags::IN)];
        poll(&mut watched, Some(&Timespec::default())).unwrap() == 0
    }

    fn check(&self) {
        assert!(self.alive(), "Expected the exact live process");
        assert_eq!(
            identity(&self.dir.metadata().unwrap()),
            identity(&fs::metadata(&self.path).unwrap())
        );
    }

    fn file(&self, path: &str, flags: OFlags) -> File {
        openat(&self.dir, path, flags | OFlags::CLOEXEC, Mode::empty())
            .unwrap()
            .into()
    }

    fn ns(&self, kind: &str) -> File {
        self.file(&format!("ns/{kind}"), OFlags::RDONLY)
    }

    fn text(&self, path: &str) -> String {
        let file = self.file(path, OFlags::RDONLY | OFlags::NOFOLLOW);
        String::from_utf8(read(&file, 16 * 1024).unwrap()).unwrap()
    }

    fn verify_ids(&self, request: &Request) {
        let status = self.text("status");
        for (field, map, id) in [
            ("Uid:", "uid_map", request.uid),
            ("Gid:", "gid_map", request.gid),
        ] {
            let id = id.to_string();
            let ids = status
                .lines()
                .find_map(|line| line.strip_prefix(field))
                .unwrap();
            assert!(ids.split_whitespace().eq([id.as_str(); 4]));
            let mapping = self.text(map);
            assert!(
                mapping
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .eq(["0", &id, "1"])
            );
        }
    }

    fn verify_empty_groups(&self) {
        assert!(
            self.text("status")
                .lines()
                .find_map(|line| line.strip_prefix("Groups:"))
                .is_some_and(|groups| groups.trim().is_empty())
        );
    }
}

fn file_id(file: &File) -> Identity {
    identity(&file.metadata().unwrap())
}

struct ProbeChild(Child);

impl ProbeChild {
    fn wait_exec(&mut self, process: &Process) {
        let cat = identity(&peer::trusted(CAT).unwrap());
        let deadline = Instant::now() + WAIT;
        while !fs::metadata(format!("{}/exe", process.path))
            .is_ok_and(|metadata| identity(&metadata) == cat)
        {
            assert!(self.0.try_wait().unwrap().is_none() && Instant::now() < deadline);
            thread::sleep(Duration::from_millis(20));
        }
        self.0.stdin.as_mut().unwrap().write_all(b"r").unwrap();
        let stdout = self.0.stdout.as_mut().unwrap();
        let mut readable = [PollFd::new(stdout, PollFlags::IN)];
        let wait = Timespec {
            tv_sec: 10,
            tv_nsec: 0,
        };
        assert_eq!(poll(&mut readable, Some(&wait)).unwrap(), 1);
        let mut byte = [0];
        stdout.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"r");
        process.check();
    }

    fn reap(&mut self) {
        drop(self.0.stdin.take());
        self.wait();
    }

    fn wait(&mut self) {
        let deadline = Instant::now() + WAIT;
        while self.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "Probe child did not exit");
            thread::sleep(Duration::from_millis(20));
        }
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for ProbeChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
}

fn members(wanted: Identity) -> io::Result<Vec<(u32, u32)>> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let tasks = match fs::read_dir(entry.path().join("task")) {
            Ok(tasks) => tasks,
            Err(error) if gone(&error) => continue,
            Err(error) => return Err(error),
        };
        for task in tasks {
            let task = task?;
            match fs::metadata(task.path().join("ns/net")) {
                Ok(meta) if identity(&meta) == wanted => {
                    let tid = task.file_name().to_string_lossy().parse().unwrap();
                    found.push((pid, tid));
                }
                Ok(_) => {}
                Err(error) if gone(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(found)
}

#[test]
#[ignore = "requires a disposable QEMU guest and a root-private keeper opt-in"]
fn namespace_by_construction() {
    let request = opt_in();
    let host = Process::pin(std::process::id());
    let keeper = Process::pin(request.keeper);
    let user = keeper.ns("user");
    construct(&request, &host, &keeper, &user);
}

fn construct(request: &Request, host: &Process, keeper: &Process, user: &File) -> File {
    let host_mount = file_id(&host.ns("mnt"));
    let host_network = file_id(&host.ns("net"));
    keeper.verify_ids(request);
    assert_eq!(file_id(user), file_id(&keeper.ns("user")));
    assert_ne!(file_id(user), file_id(&host.ns("user")));
    assert_ne!(file_id(&keeper.ns("mnt")), host_mount);
    assert_eq!(file_id(&keeper.ns("net")), host_network);

    for program in ["/usr/bin/unshare", CAT] {
        assert!(peer::trusted(program).unwrap().is_file());
    }
    let namespace = format!("--user={}/fd/{}", host.path, user.as_raw_fd());
    keeper.check();
    let mut creator = ProbeChild(
        trusted_command("/usr/bin/nsenter")
            .args([
                &namespace,
                "--setuid=0",
                "--setgid=0",
                "--no-fork",
                "--",
                "/usr/bin/unshare",
                "--net",
                "--",
                CAT,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pid = creator.0.id();
    let process = Process::pin(pid);
    creator.wait_exec(&process);
    process.verify_ids(request);
    process.verify_empty_groups();
    assert_eq!(file_id(&process.ns("user")), file_id(user));
    assert_eq!(file_id(&process.ns("mnt")), host_mount);
    assert_eq!(file_id(&process.ns("cgroup")), file_id(&host.ns("cgroup")));
    assert_eq!(process.text("cgroup"), host.text("cgroup"));
    let mut descriptors: Vec<_> = fs::read_dir(format!("{}/fd", process.path))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    descriptors.sort();
    assert_eq!(descriptors, ["0", "1", "2"]);

    let network = process.ns("net");
    let net = file_id(&network);
    assert_eq!(
        i128::from(fstatfs(&network).unwrap().f_type),
        i128::from(NSFS_MAGIC)
    );
    assert_ne!(net, host_network);
    assert_eq!(members(net).unwrap(), [(pid, pid)]);

    verify_kernel_owner("net", pid, &network, user);
    assert_eq!(file_id(&process.ns("net")), net);
    assert_eq!(file_id(&process.ns("user")), file_id(user));
    process.check();

    creator.reap();
    assert!(!process.alive());
    assert!(members(net).unwrap().is_empty());
    assert_eq!(file_id(&network), net);
    assert_eq!(file_id(&keeper.ns("user")), file_id(user));
    keeper.check();
    network
}

fn verify_kernel_owner(kind: &str, pid: u32, namespace: &File, user: &File) {
    // util-linux reads NS_GET_USERNS for ONS on the named live task.
    let observed = trusted_command("/usr/bin/lsns")
        .args([
            "--type",
            kind,
            "--task",
            &pid.to_string(),
            "--noheadings",
            "--raw",
            "--output",
            "NS,ONS",
        ])
        .output()
        .unwrap();
    let numbers = [
        file_id(namespace)[1].to_string(),
        file_id(user)[1].to_string(),
    ];
    assert!(observed.status.success());
    assert!(
        String::from_utf8(observed.stdout)
            .unwrap()
            .split_whitespace()
            .eq(numbers)
    );
}
