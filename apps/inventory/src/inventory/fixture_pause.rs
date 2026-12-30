//! Disposable guest fixture for the installed stream reader only.
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FlockOperation, Mode, OFlags, ResolveFlags, flock, openat2};

use crate::inventory::{Instance, Runtime, config};

const DOMAIN: &str = "/run/palladium-watch-pause";

pub(super) struct Pause {
    path: PathBuf,
    directory: File,
    lock: File,
    owner: u32,
    controller: u32,
    generation: Option<u64>,
}

pub(super) struct Cycle {
    owner: u32,
    reader: Option<File>,
    pub(super) changed: bool,
}

#[cfg(any(test, feature = "fixture-watcher-exchange"))]
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Held {
    directory: (u64, u64),
    lock: (u64, u64),
    marker: (u64, u64),
    generation: u64,
}

impl Cycle {
    pub(super) fn includes(&self, instance: &Instance) -> bool {
        instance.runtime == Runtime::Podman && instance.owner_uid == self.owner
    }

    pub(super) fn blocked(&self) -> bool {
        self.reader.is_none()
    }
}

fn identity(file: &File) -> io::Result<(u64, u64)> {
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

fn directory(path: &Path, controller: u32) -> io::Result<File> {
    let file = config::open(path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let metadata = file.metadata()?;
    if metadata.uid() != controller || metadata.mode() & 0o7777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn protected(directory: &File, name: &str, controller: u32) -> io::Result<File> {
    let file: File = openat2(
        directory,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?
    .into();
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != controller
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

impl Pause {
    pub(super) fn installed(owner: u32) -> io::Result<Self> {
        Self::open(Path::new(DOMAIN), owner, 0)
    }

    pub(super) fn open(path: &Path, owner: u32, controller: u32) -> io::Result<Self> {
        if owner == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let directory = directory(path, controller)?;
        let lock = protected(&directory, &format!("{owner}.lock"), controller)?;
        Ok(Self {
            path: path.into(),
            directory,
            lock,
            owner,
            controller,
            generation: None,
        })
    }

    fn checked_lock(&self) -> io::Result<(File, File)> {
        let current = directory(&self.path, self.controller)?;
        if identity(&current)? != identity(&self.directory)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let reader = protected(&current, &format!("{}.lock", self.owner), self.controller)?;
        if identity(&reader)? != identity(&self.lock)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok((current, reader))
    }

    fn marker(&self, directory: &File) -> io::Result<(File, u64)> {
        let mut marker = protected(
            directory,
            &format!("{}.generation", self.owner),
            self.controller,
        )?;
        let mut text = String::new();
        (&mut marker).take(22).read_to_string(&mut text)?;
        let generation = text
            .strip_suffix('\n')
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        if text != format!("{generation}\n")
            || self.generation.is_some_and(|last| generation < last)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((marker, generation))
    }

    fn read(&self) -> io::Result<(File, u64)> {
        let (directory, reader) = self.checked_lock()?;
        flock(&reader, FlockOperation::NonBlockingLockShared)?;
        Ok((reader, self.marker(&directory)?.1))
    }

    #[cfg(any(test, feature = "fixture-watcher-exchange"))]
    fn lease(&self, directory: &File, lock: &File) -> io::Result<Held> {
        let (marker, generation) = self.marker(directory)?;
        Ok(Held {
            directory: identity(directory)?,
            lock: identity(lock)?,
            marker: identity(&marker)?,
            generation,
        })
    }

    #[cfg(any(test, feature = "fixture-watcher-exchange"))]
    pub(super) fn held(&self, owner: u32) -> io::Result<Held> {
        if owner != self.owner {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (directory, reader) = self.checked_lock()?;
        match flock(&reader, FlockOperation::NonBlockingLockShared) {
            Err(rustix::io::Errno::WOULDBLOCK) => self.lease(&directory, &reader),
            Err(error) => Err(error.into()),
            Ok(()) => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }

    #[cfg(any(test, feature = "fixture-watcher-exchange"))]
    pub(super) fn shared_fixture(&self, owner: u32) -> io::Result<(File, Held)> {
        if owner != self.owner {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (directory, reader) = self.checked_lock()?;
        flock(&reader, FlockOperation::NonBlockingLockShared)?;
        let lease = self.lease(&directory, &reader)?;
        Ok((reader, lease))
    }

    #[cfg(any(test, feature = "fixture-watcher-exchange"))]
    pub(super) fn recheck_shared_fixture(&self, reader: &File, expected: &Held) -> io::Result<()> {
        let (directory, current) = self.checked_lock()?;
        if identity(reader)? != identity(&current)?
            || self.lease(&directory, &current)? != *expected
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    #[cfg(any(test, feature = "fixture-watcher-exchange"))]
    pub(super) fn blocked_cycle(&self, owner: u32, expected: &Held) -> io::Result<Cycle> {
        if self.held(owner)? != *expected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Cycle {
            owner,
            reader: None,
            changed: false,
        })
    }

    #[cfg(feature = "fixture-watcher-resume")]
    pub(super) fn resume_cycle(
        &mut self,
        owner: u32,
        prior: &Held,
        next: &Held,
    ) -> io::Result<(File, Cycle)> {
        if self.generation != Some(prior.generation)
            || prior.generation.checked_add(1) != Some(next.generation)
            || next.directory != prior.directory
            || next.lock != prior.lock
            || next.marker.0 != prior.marker.0
            || next.marker == prior.marker
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (outer, current) = self.shared_fixture(owner)?;
        if current != *next {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let cycle = self.cycle();
        if cycle.blocked() || !cycle.changed || self.generation != Some(next.generation) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.recheck_shared_fixture(&outer, next)?;
        Ok((outer, cycle))
    }

    pub(super) fn cycle(&mut self) -> Cycle {
        let mut cycle = Cycle {
            owner: self.owner,
            reader: None,
            changed: false,
        };
        if let Ok((reader, generation)) = self.read() {
            cycle.changed = self.generation != Some(generation);
            self.generation = Some(generation);
            cycle.reader = Some(reader);
        }
        cycle
    }
}
