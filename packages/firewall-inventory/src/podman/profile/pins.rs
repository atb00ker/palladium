use std::fs::{File, read_dir};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, fstatfs, openat};

use crate::CONFIG;
use crate::config::open;
use crate::endpoint::{SocketIdentity, socket_identity};
use crate::podman::listener::Listener;
use crate::podman::profile::{MANAGED, Setup, require};

struct Pin {
    path: PathBuf,
    file: File,
    original: SocketIdentity,
}

impl Pin {
    fn hold(
        path: impl Into<PathBuf>,
        uid: u32,
        mode: Option<u32>,
        directory: bool,
    ) -> io::Result<Self> {
        let path = path.into();
        let file = open(&path, OFlags::PATH)?;
        let meta = file.metadata()?;
        require(
            meta.uid() == uid
                && meta.mode() & 0o022 == 0
                && mode.is_none_or(|expected| meta.mode() & 0o7777 == expected)
                && if directory {
                    meta.is_dir()
                } else {
                    meta.is_file() && meta.nlink() == 1
                },
        )?;
        Ok(Self {
            path,
            file,
            original: socket_identity(&meta),
        })
    }

    fn check(&self, stable_time: bool) -> io::Result<()> {
        let current = open(&self.path, OFlags::PATH)?.metadata()?;
        let meta = self.file.metadata()?;
        require(
            (current.dev(), current.ino()) == (meta.dev(), meta.ino())
                && (!stable_time || socket_identity(&meta) == self.original),
        )
    }

    fn visible(&self, listener: &Listener) -> io::Result<()> {
        let meta = listener.visible(&self.path)?.metadata()?;
        require((meta.dev(), meta.ino()) == (self.original.0, self.original.1))
    }
}

pub(super) struct Pins {
    config: Pin,
    managed: Pin,
    runtime: Pin,
    leaf: Pin,
    group: Pin,
    stores: [Pin; 2],
}

impl Pins {
    pub(super) fn parent(&self) -> &File {
        &self.group.file
    }

    pub(super) fn pin(subject: &Setup) -> io::Result<Self> {
        let uid = subject.uid;
        let runtime = format!("/run/user/{uid}");
        let group = format!(
            "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/{}",
            subject.slice
        );
        Ok(Self {
            config: Pin::hold(CONFIG, 0, Some(0o600), false)?,
            managed: Pin::hold(MANAGED, 0, Some(0o755), false)?,
            runtime: Pin::hold(&runtime, uid, Some(0o700), true)?,
            leaf: Pin::hold(format!("{runtime}/podman"), 0, Some(0o700), true)?,
            group: Pin::hold(group, uid, None, true)?,
            stores: [
                Pin::hold(subject.graph_root(), uid, None, true)?,
                Pin::hold(subject.run_root(), uid, None, true)?,
            ],
        })
    }

    pub(super) fn check_custody(&self, subject: &Setup, listener: &Listener) -> io::Result<()> {
        for path in [
            "/",
            "/etc",
            "/etc/palladium",
            "/usr",
            "/usr/bin",
            "/usr/lib",
            "/usr/lib/palladium",
            "/run",
            "/run/user",
            "/home",
        ] {
            let meta = open(Path::new(path), OFlags::PATH | OFlags::DIRECTORY)?.metadata()?;
            require(meta.uid() == 0 && meta.mode() & 0o022 == 0)?;
        }
        self.config.check(true)?;
        self.managed.check(true)?;
        self.managed.visible(listener)?;
        self.runtime.check(false)?;
        let runtime = self.runtime.file.metadata()?;
        require(runtime.uid() == subject.uid && runtime.mode() & 0o7777 == 0o700)?;
        self.leaf.check(true)?;
        let mut entries = read_dir(format!("/proc/self/fd/{}", self.leaf.file.as_raw_fd()))?;
        require(
            entries
                .next()
                .transpose()?
                .is_some_and(|entry| entry.file_name() == "podman.sock")
                && entries.next().is_none(),
        )?;
        for store in &self.stores {
            store.check(false)?;
            let meta = store.file.metadata()?;
            require(meta.uid() == subject.uid && meta.mode() & 0o022 == 0)?;
            store.visible(listener)?;
        }
        self.group.check(false)?;
        let group = self.group.file.metadata()?;
        require(
            [group.dev(), group.ino()] == subject.parent
                && group.uid() == subject.uid
                && fstatfs(&self.group.file)?.f_type == 0x63677270,
        )
    }

    pub(super) fn empty_parent(&self) -> io::Result<()> {
        for (name, expected) in [
            ("cgroup.events", "populated 0"),
            ("cgroup.stat", "nr_descendants 0"),
        ] {
            let file = File::from(openat(
                &self.group.file,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )?);
            let mut raw = String::new();
            file.take(4097).read_to_string(&mut raw)?;
            require(raw.len() <= 4096 && raw.lines().any(|line| line == expected))?;
        }
        Ok(())
    }
}

#[test]
fn refuse_a_replaced_or_redirected_leaf_and_config() {
    use std::fs;
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let uid = rustix::process::getuid().as_raw();
    let leaf = dir.path().join("podman");
    fs::create_dir(&leaf).unwrap();
    let pinned = Pin::hold(&leaf, uid, None, true).unwrap();
    pinned.check(true).unwrap();
    let old = dir.path().join("old");
    fs::rename(&leaf, &old).unwrap();
    symlink(&old, &leaf).unwrap();
    assert!(pinned.check(false).is_err());
    fs::remove_file(&leaf).unwrap();
    fs::create_dir(&leaf).unwrap();
    assert!(pinned.check(false).is_err());
    let path = dir.path().join("config");
    fs::write(&path, "original").unwrap();
    let config = Pin::hold(&path, uid, None, false).unwrap();
    config.check(true).unwrap();
    fs::rename(&path, dir.path().join("prior")).unwrap();
    fs::write(&path, "original").unwrap();
    assert!(config.check(true).is_err());
}
