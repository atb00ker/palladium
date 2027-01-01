use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, fstatfs, openat2};

use crate::{Binding, Engine, Error, Guard, ROOT, kernel};

// Linux UAPI, linux/magic.h.
const CGROUP2: u32 = 0x63677270;
const BPF_FS: u32 = 0xcafe4a11;

fn open(path: &str, flags: OFlags) -> io::Result<File> {
    Ok(openat2(
        CWD,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?
    .into())
}

fn directory(path: &str, magic: u32) -> Result<File, Error> {
    let file = open(path, OFlags::DIRECTORY | OFlags::RDONLY)?;
    let status = fstatfs(&file).map_err(io::Error::from)?;
    if i128::from(status.f_type) != i128::from(magic) {
        return Err(Error::UnsafeHost);
    }
    Ok(file)
}

pub(crate) fn private_directory(path: &str) -> Result<(), Error> {
    let owner = directory(path, BPF_FS)?.metadata()?;
    if owner.uid() != 0 || owner.mode() & 0o777 != 0o700 {
        return Err(Error::UnsafeHost);
    }
    Ok(())
}

fn host() -> Result<(), Error> {
    if !rustix::process::geteuid().is_root() {
        return Err(Error::UnsafeHost);
    }
    private_directory(ROOT)?;
    for path in [
        "/usr/lib/palladium",
        kernel::OBJECT,
        "/usr/bin/timeout",
        "/usr/sbin/bpftool",
    ] {
        trusted_object(path)?;
    }
    Ok(())
}

pub(crate) fn trusted_object(path: &str) -> Result<(), Error> {
    let metadata = open(path, OFlags::PATH)?.metadata()?;
    if metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || (path != "/usr/lib/palladium" && !metadata.is_file())
    {
        return Err(Error::UnsafeHost);
    }
    Ok(())
}

fn path(binding: &Binding) -> String {
    let slice = Guard::slice(binding.nonce);
    match binding.owner_uid {
        0 => format!("/sys/fs/cgroup/{slice}"),
        uid => format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/{slice}"),
    }
}

fn init_path(parent: &str, engine: Engine, id: &str) -> String {
    match engine {
        Engine::Docker => format!("{parent}/docker-{id}.scope"),
        Engine::Podman => format!("{parent}/libpod-{id}.scope/container"),
    }
}

pub(crate) struct Group {
    pub(crate) file: File,
    pub(crate) inode: u64,
    owner_uid: u32,
    path: String,
}

impl Group {
    pub(crate) fn open(binding: &Binding) -> Result<Self, Error> {
        host()?;
        let path = path(binding);
        let file = directory(&path, CGROUP2)?;
        file.try_lock().map_err(|_| Error::Occupied)?;
        let metadata = file.metadata()?;
        if metadata.uid() != binding.owner_uid {
            return Err(Error::Mismatch);
        }
        Ok(Self {
            file,
            inode: metadata.ino(),
            owner_uid: binding.owner_uid,
            path,
        })
    }

    pub(crate) fn recheck(&self) -> Result<(), Error> {
        let current = directory(&self.path, CGROUP2)?.metadata()?;
        let expected = self.file.metadata()?;
        if current.ino() != self.inode
            || current.dev() != expected.dev()
            || current.uid() != self.owner_uid
        {
            return Err(Error::Mismatch);
        }
        Ok(())
    }

    pub(crate) fn check_parent(&self, parent: &File) -> Result<(), Error> {
        let pinned = parent.metadata()?;
        if pinned.ino() != self.inode || pinned.dev() != self.file.metadata()?.dev() {
            return Err(Error::Mismatch);
        }
        Ok(())
    }

    pub(crate) fn check_binding(&self, binding: &Binding) -> Result<(), Error> {
        if self.path != path(binding) {
            return Err(Error::Mismatch);
        }
        Ok(())
    }

    fn read(&self, name: &str) -> Result<String, Error> {
        let mut events = String::new();
        let file: File = rustix::fs::openat(
            &self.file,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(io::Error::from)?
        .into();
        file.take(4096).read_to_string(&mut events)?;
        Ok(events)
    }

    pub(crate) fn init(&self, binding: &Binding, inode: u64) -> Result<File, Error> {
        let path = init_path(&self.path, binding.engine, &binding.container_id);
        let file = directory(&path, CGROUP2)?;
        let metadata = file.metadata()?;
        if metadata.dev() != self.file.metadata()?.dev()
            || metadata.ino() != inode
            || metadata.uid() != self.owner_uid
        {
            return Err(Error::Mismatch);
        }
        self.recheck()?;
        Ok(file)
    }

    pub(crate) fn require_empty(&self) -> Result<(), Error> {
        if !self
            .read("cgroup.events")?
            .lines()
            .any(|line| line == "populated 0")
            || !self
                .read("cgroup.stat")?
                .lines()
                .any(|line| line == "nr_descendants 0")
        {
            return Err(Error::Occupied);
        }
        self.recheck()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_paths_match_the_engine_specific_oci_placement() {
        let parent = format!("/sys/fs/cgroup/{}", Guard::slice([1; 16]));
        let id = "b".repeat(64);
        assert_eq!(
            init_path(&parent, Engine::Docker, &id),
            format!("{parent}/docker-{id}.scope")
        );
        assert_eq!(
            init_path(&parent, Engine::Podman, &id),
            format!("{parent}/libpod-{id}.scope/container")
        );
    }
}
