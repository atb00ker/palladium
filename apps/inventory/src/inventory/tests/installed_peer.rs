//! Read-only credential observation of the packaged Accept=yes worker.
use std::collections::BTreeMap;
use std::fs::{self, Metadata};
use std::io::{IoSliceMut, Read, Write, stdout};
use std::mem::MaybeUninit;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::{OFlags, fstat};
use rustix::net::sockopt::{Timeout, set_socket_passcred, set_socket_timeout, socket_peercred};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SocketAddrUnix, SocketFlags, SocketType, UCred, connect, recvmsg, socket_with,
};
use rustix::process::{PidfdFlags, geteuid, getuid, pidfd_open};
use serde_json::Value;

use crate::inventory::CONFIG;
use crate::inventory::config::{Config, full_id, open};

const SOCKET: &str = "/run/palladium-inventory.sock";
const EXECUTABLE: &str = "/usr/bin/palladium-inventory";
const TEMPLATE: &str = "/usr/lib/systemd/system/palladium-inventory@.service";
const OPT_IN: &str = "/run/palladium-inventory-peer-fixture";
const FRAME_LIMIT: usize = 4096;

fn remaining(deadline: Instant) -> Duration {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .expect("Installed peer probe exceeded its deadline")
}

fn command(program: &str, args: &[&str]) -> String {
    let output = Command::new("/usr/bin/timeout")
        .args(["5s", program])
        .args(args)
        .output()
        .expect("run a fixture control command");
    assert!(output.status.success(), "Fixture command failed: {program}");
    String::from_utf8(output.stdout).expect("read fixture command output")
}

fn properties(unit: &str, names: &str) -> String {
    command(
        "/usr/bin/systemctl",
        &["show", "--all", "--property", names, unit],
    )
}

fn workers() -> String {
    command(
        "/usr/bin/systemctl",
        &[
            "list-units",
            "--type=service",
            "--state=running",
            "--plain",
            "--no-legend",
            "--no-pager",
            "palladium-inventory@*.service",
        ],
    )
}

fn socket_node(path: &Path, follow: bool) -> (u64, u64) {
    let info = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
    .expect("read socket inode");
    assert!(info.file_type().is_socket() && info.uid() == 0);
    if !follow {
        assert_eq!(info.mode() & 0o7777, 0o600);
    }
    identity(&info)
}

fn identity(info: &Metadata) -> (u64, u64) {
    (info.dev(), info.ino())
}

fn receive(fd: &OwnedFd, deadline: Instant) -> (UCred, Vec<u8>) {
    let mut data = Vec::new();
    let mut credential = None;
    while data.len() < FRAME_LIMIT {
        set_socket_timeout(fd, Timeout::Recv, Some(remaining(deadline))).unwrap();
        let mut bytes = [0; FRAME_LIMIT];
        let limit = FRAME_LIMIT - data.len();
        let mut buffer = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
        let mut control = RecvAncillaryBuffer::new(&mut buffer);
        let frame = recvmsg(
            fd,
            &mut [IoSliceMut::new(&mut bytes[..limit])],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )
        .expect("receive installed worker bytes");
        assert!(
            frame.bytes > 0
                && !frame
                    .flags
                    .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
        );
        let mut controls = control.drain();
        let Some(RecvAncillaryMessage::ScmCredentials(found)) = controls.next() else {
            panic!("The frame did not carry kernel sender credentials");
        };
        assert!(found.uid.is_root() && found.pid.as_raw_nonzero().get() > 1);
        assert!(controls.next().is_none());
        assert_eq!(*credential.get_or_insert(found), found);
        let received = &bytes[..frame.bytes];
        if let Some(end) = received.iter().position(|byte| *byte == b'\n') {
            data.extend_from_slice(&received[..end]);
            remaining(deadline);
            return (found, data);
        }
        data.extend_from_slice(received);
    }
    panic!("No complete inventory frame within the fixture limit");
}

struct Worker {
    socket: OwnedFd,
    pidfd: OwnedFd,
    pid: i32,
    endpoint: (u64, u64),
}

fn observe(deadline: Instant, listener: (u64, u64)) -> Worker {
    assert_eq!(socket_node(Path::new(SOCKET), false), listener);
    let socket = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    set_socket_passcred(&socket, true).unwrap();
    set_socket_timeout(&socket, Timeout::Send, Some(remaining(deadline))).unwrap();
    connect(&socket, &SocketAddrUnix::new(SOCKET).unwrap()).expect("connect to installed socket");
    let connected = socket_peercred(&socket).unwrap();
    assert!(
        connected.uid.is_root() && connected.pid.as_raw_nonzero().get() == 1,
        "Expected systemd listener credentials on the connector"
    );
    let (sender, bytes) = receive(&socket, deadline);
    let pid = sender.pid.as_raw_nonzero().get();
    let pidfd = pidfd_open(sender.pid, PidfdFlags::empty()).expect("pin installed worker PID");
    let frame: Value =
        serde_json::from_slice(&bytes).expect("decode the ordinary v1 stream snapshot");
    assert_eq!(frame["version"], 1);
    assert_eq!(frame["kind"], "snapshot");
    assert_eq!(frame["sequence"], 1);
    assert_eq!(
        frame["report"]["endpoints"]
            .as_object()
            .map(|endpoints| endpoints.len()),
        Some(0)
    );
    assert_eq!(
        frame["report"]["workloads"].as_array().map(Vec::len),
        Some(0)
    );
    assert!(frame["report"]["revision"].as_str().is_some_and(full_id));

    let units = workers();
    let mut lines = units.lines();
    let unit = lines
        .next()
        .and_then(|line| line.split_whitespace().next())
        .expect("one installed worker");
    assert!(
        lines.next().is_none(),
        "Expected only one accepted inventory worker"
    );
    assert!(unit.starts_with("palladium-inventory@") && unit.ends_with(".service"));
    let values = properties(
        unit,
        "Id,ActiveState,SubState,MainPID,FragmentPath,DropInPaths",
    );
    let values: BTreeMap<_, _> = values
        .lines()
        .map(|line| line.split_once('=').unwrap())
        .collect();
    assert_eq!(values["Id"], unit);
    assert_eq!(values["ActiveState"], "active");
    assert_eq!(values["SubState"], "running");
    assert_eq!(values["MainPID"].parse(), Ok(pid));
    assert_eq!(values["DropInPaths"], "");
    assert_eq!(
        identity(&fs::metadata(values["FragmentPath"]).unwrap()),
        identity(&fs::metadata(TEMPLATE).unwrap())
    );

    let executable = fs::symlink_metadata(EXECUTABLE).unwrap();
    assert!(executable.is_file() && executable.uid() == 0 && executable.mode() & 0o022 == 0);
    let process = Path::new("/proc").join(pid.to_string());
    assert_eq!(
        identity(&fs::metadata(process.join("exe")).unwrap()),
        identity(&executable)
    );
    let endpoint = socket_node(&process.join("fd/0"), true);
    let local = fstat(&socket).unwrap();
    assert_eq!(endpoint, socket_node(&process.join("fd/1"), true));
    assert_ne!(endpoint, listener);
    assert_ne!(endpoint, (local.st_dev, local.st_ino));
    assert_eq!(socket_node(Path::new(SOCKET), false), listener);
    assert_eq!(
        poll(
            &mut [PollFd::new(&pidfd, PollFlags::IN)],
            Some(&Timespec::default())
        )
        .unwrap(),
        0
    );
    remaining(deadline);
    writeln!(
        stdout().lock(),
        "PASS listener PID 1, frame sender and installed worker MainPID {pid}, shared worker fd 0/1"
    )
    .unwrap();
    Worker {
        socket,
        pidfd,
        pid,
        endpoint,
    }
}

#[test]
#[ignore = "requires an opted-in offline QEMU guest and the installed inventory socket"]
fn installed_peer_credentials_distinguish_listener_and_worker() {
    assert!(getuid().is_root() && geteuid().is_root());
    assert_eq!(
        command("/usr/bin/systemd-detect-virt", &["--vm"]).trim(),
        "qemu"
    );
    let interfaces: Vec<_> = fs::read_dir("/sys/class/net")
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(interfaces, ["lo"]);
    let marker =
        open(Path::new(OPT_IN), OFlags::RDONLY | OFlags::NONBLOCK).expect("private fixture opt-in");
    let info = marker.metadata().unwrap();
    assert!(
        info.is_file() && info.uid() == 0 && info.nlink() == 1 && info.mode() & 0o7777 == 0o600
    );
    let mut bytes = Vec::new();
    marker.take(7).read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"probe\n");
    assert!(
        Config::read(Path::new(CONFIG))
            .unwrap()
            .instances
            .is_empty()
    );
    assert_eq!(
        properties("palladium-firewalld.service", "ActiveState").trim(),
        "ActiveState=inactive"
    );
    assert_eq!(
        properties("palladium-inventory.socket", "ActiveState").trim(),
        "ActiveState=active"
    );
    assert!(workers().trim().is_empty());

    let listener = socket_node(Path::new(SOCKET), false);
    let deadline = Instant::now() + Duration::from_secs(30);
    let first = observe(deadline, listener);
    drop(first.socket);
    let mut exit = [PollFd::new(&first.pidfd, PollFlags::IN)];
    let wait = Timespec::try_from(remaining(deadline)).unwrap();
    assert_eq!(
        poll(&mut exit, Some(&wait)).unwrap(),
        1,
        "First worker did not exit"
    );
    assert!(exit[0].revents().contains(PollFlags::IN));
    let second = observe(deadline, listener);
    assert_ne!(first.pid, second.pid);
    assert_ne!(first.endpoint, second.endpoint);
    writeln!(
        stdout().lock(),
        "PASS reconnect used a new installed worker and accepted endpoint on the same listener"
    )
    .unwrap();
}
