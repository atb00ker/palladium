//! Guest observations require the trusted owner to serialize the whole engine.
//! The user manager moves Podman into a delegated scope. Its inode is a
//! correlation check, never proof of exclusive control or process ancestry.
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::net::sockopt::socket_peercred;

use crate::linux::netns_probe::present::Presented;
use crate::linux::netns_probe::{Process, Request, file_id, peer};
use crate::linux::protocol::Channel;
use crate::linux::{WRAPPER, store};

const PODMAN: &str = "/usr/bin/podman";
const CONMON: &str = "/usr/bin/conmon";

fn directory(path: &str) -> File {
    peer::open(path, OFlags::PATH | OFlags::DIRECTORY).unwrap()
}

fn socket(path: &str, uid: u32) -> File {
    let file = peer::open(path, OFlags::PATH).unwrap();
    let meta = file.metadata().unwrap();
    assert!(meta.file_type().is_socket() && meta.nlink() == 1 && meta.uid() == uid);
    assert_eq!(meta.mode() & 0o002, 0);
    file
}

fn private(path: &str) -> File {
    let file = directory(path);
    let meta = file.metadata().unwrap();
    assert_eq!(
        (meta.uid(), meta.gid(), meta.mode() & 0o7777),
        (0, 0, 0o700)
    );
    file
}

struct Actor {
    process: Process,
    binary: File,
    path: &'static str,
}

impl Actor {
    fn pin(pid: u32, path: &'static str) -> Self {
        assert!(pid > 1);
        let process = Process::pin(pid);
        let binary = process.file("exe", OFlags::PATH);
        Self {
            process,
            binary,
            path,
        }
    }

    fn check(&self, request: &Request, views: &Presented<'_>) {
        let trusted = peer::trusted(self.path).unwrap();
        assert!(trusted.is_file());
        assert_eq!(file_id(&self.binary), peer::identity(&trusted));
        let process = &self.process;
        assert_eq!(
            file_id(&process.file("exe", OFlags::PATH)),
            file_id(&self.binary)
        );
        process.verify_ids(request);
        assert_eq!(file_id(&process.ns("user")), file_id(views.user));
        assert_eq!(file_id(&process.ns("mnt")), file_id(views.mount));
        process.check();
    }

    fn in_scope(&self, scope: &str) -> bool {
        self.process.text("cgroup") == format!("0::{scope}\n")
    }

    fn parent(&self) -> u32 {
        self.process
            .text("status")
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }
}

pub(super) struct Listener {
    actor: Actor,
    pid: u32,
    parent: String,
    directory: File,
    node: File,
    scope: String,
    group: File,
}

impl Listener {
    pub(super) fn pin(uid: u32, pid: u32) -> Self {
        let parent = format!("/run/user/{uid}/podman");
        let directory = private(&parent);
        let node = socket(&format!("{parent}/podman.sock"), uid);
        let scope = format!(
            "/user.slice/user-{uid}.slice/user@{uid}.service/user.slice/podman-{pid}.scope"
        );
        let group = self::directory(&format!("/sys/fs/cgroup{scope}"));
        let actor = Actor::pin(pid, PODMAN);
        Self {
            actor,
            pid,
            parent,
            directory,
            node,
            scope,
            group,
        }
    }

    pub(super) fn connect(&self, request: &Request, views: &Presented<'_>) -> UnixStream {
        let stream =
            UnixStream::connect(format!("/proc/self/fd/{}", self.node.as_raw_fd())).unwrap();
        for set in [UnixStream::set_read_timeout, UnixStream::set_write_timeout] {
            set(&stream, Some(Duration::from_secs(15))).unwrap();
        }
        self.check(request, views, &stream);
        stream
    }

    pub(super) fn check(&self, request: &Request, views: &Presented<'_>, stream: &UnixStream) {
        let peer = socket_peercred(stream).unwrap();
        assert_eq!(peer.pid.as_raw_nonzero().get() as u32, self.pid);
        assert_eq!(
            (peer.uid.as_raw(), peer.gid.as_raw()),
            (request.uid, request.gid)
        );
        assert_eq!(file_id(&private(&self.parent)), file_id(&self.directory));
        let current = socket(&format!("{}/podman.sock", self.parent), request.uid);
        assert_eq!(file_id(&current), file_id(&self.node));
        self.actor.check(request, views);
        assert!(self.actor.in_scope(&self.scope));
        let current = directory(&format!("/sys/fs/cgroup{}", self.scope));
        assert_eq!(file_id(&current), file_id(&self.group));
    }

    pub(super) fn alone(&self) {
        let path = format!("/sys/fs/cgroup{}/cgroup.procs", self.scope);
        let file = peer::open(&path, OFlags::RDONLY).unwrap();
        assert_eq!(
            store::read(&file, 128).unwrap(),
            format!("{}\n", self.pid).as_bytes()
        );
    }

    pub(super) fn stopped(&self) {
        let process = &self.actor.process;
        process.check();
        let tasks = || {
            let mut ids: Vec<u32> = std::fs::read_dir(format!("{}/task", process.path))
                .unwrap()
                .map(|task| task.unwrap().file_name().to_str().unwrap().parse().unwrap())
                .collect();
            ids.sort_unstable();
            ids
        };
        let observed = tasks();
        assert!(observed.contains(&self.pid));
        for tid in &observed {
            let status = process.text(&format!("task/{tid}/status"));
            assert!(status.lines().any(|line| line.starts_with("State:\tT ")));
        }
        assert_eq!(tasks(), observed);
        process.check();
    }
}

pub(super) struct Foreign {
    actor: Actor,
    scope: String,
    group: File,
}

impl Foreign {
    pub(super) fn pin(uid: u32, pid: u32, api: &Listener) -> Self {
        assert_ne!(pid, api.pid);
        let scope = format!(
            "/user.slice/user-{uid}.slice/user@{uid}.service/user.slice/podman-{pid}.scope"
        );
        let group = directory(&format!("/sys/fs/cgroup{scope}"));
        assert_ne!(file_id(&group), file_id(&api.group));
        Self {
            actor: Actor::pin(pid, PODMAN),
            scope,
            group,
        }
    }

    pub(super) fn confirm(&self, request: &Request, views: &Presented<'_>, callback: &Callback) {
        self.actor.check(request, views);
        assert!(self.actor.in_scope(&self.scope));
        assert_eq!(
            file_id(&directory(&format!("/sys/fs/cgroup{}", self.scope))),
            file_id(&self.group)
        );
        assert!(callback.wrapper.in_scope(&self.scope) && callback.conmon.in_scope(&self.scope));
    }
}

pub(super) struct Callback {
    wrapper: Actor,
    conmon: Actor,
    pub(super) parent: u32,
}

impl Callback {
    pub(super) fn pin(channel: &Channel) -> Self {
        let wrapper = Actor::pin(
            channel.credential.pid.as_raw_nonzero().get() as u32,
            WRAPPER,
        );
        let parent = wrapper.parent();
        let conmon = Actor::pin(parent, CONMON);
        Self {
            wrapper,
            conmon,
            parent,
        }
    }

    pub(super) fn matches(
        &self,
        request: &Request,
        views: &Presented<'_>,
        listener: &Listener,
    ) -> bool {
        self.conmon.check(request, views);
        self.wrapper.check(request, views);
        assert_eq!(self.wrapper.parent(), self.parent);
        self.conmon.process.check();
        self.conmon.in_scope(&listener.scope) && self.wrapper.in_scope(&listener.scope)
    }

    pub(super) fn retained(&self, request: &Request, views: &Presented<'_>, listener: &Listener) {
        self.conmon.check(request, views);
        assert!(self.conmon.in_scope(&listener.scope));
    }
}

pub(super) fn pending(stream: &UnixStream) {
    let mut watch = [PollFd::new(stream, PollFlags::IN)];
    assert_eq!(
        poll(&mut watch, Some(&Timespec::default())).unwrap(),
        0,
        "init completed early"
    );
}
