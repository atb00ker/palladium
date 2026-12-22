use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use palladium_domain::Refusal;
use palladium_domain::policy::{Policy, SIZE_LIMIT, Source, check_filename};
use rustix::fs::{Mode, OFlags};

use crate::{Error, System};

/// Whether the reader relies on the files being under an administrator's control.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// For display: any readable regular file.
    Any,
    /// For applying: owned by the current user, who is root, and writable by nobody else.
    Administrator,
}

impl System {
    pub(crate) fn inspect(&self, filename: &str, trust: Trust) -> Result<Policy, Error> {
        check_filename(filename)?;
        self.check_folders(trust)?;
        let local = self.profiles.join("local");
        let source = Source::parse(filename, read_policy(&self.profiles.join(filename), trust)?)?;
        for marker in ["disable", "force-complain"] {
            if fs::symlink_metadata(self.profiles.join(marker).join(filename)).is_ok() {
                return Err(Error::refused(
                    "This profile is disabled or set to log violations. Choose an enforcing profile.",
                ));
            }
        }
        let local = match read_policy(&local.join(filename), trust) {
            Err(Error::Access(error)) if error.kind() == ErrorKind::NotFound => None,
            local => Some(local?),
        };
        Ok(Policy::parse(source, local)?)
    }

    pub(crate) fn check_folders(&self, trust: Trust) -> Result<(), Error> {
        if trust == Trust::Administrator {
            check_folder(&self.profiles)?;
            check_folder(&self.profiles.join("local"))?;
        }
        Ok(())
    }

    /// An abstraction is policy that a rule pulls in by name, so it needs the same trust.
    pub(crate) fn check_abstraction(&self, name: &str, trust: Trust) -> Result<(), Error> {
        let mut path = self.profiles.join("abstractions");
        for part in name.split('/') {
            if trust == Trust::Administrator {
                check_folder(&path)?;
            }
            path.push(part);
        }
        match read_policy(&path, trust) {
            Err(Error::Access(error)) if error.kind() == ErrorKind::NotFound => {
                Err(Refusal::new(format!("The abstraction {name} is not installed.")).into())
            }
            result => result.map(|_| ()),
        }
    }
}

pub fn check_folder(path: &Path) -> Result<(), Error> {
    let folder = fs::symlink_metadata(path)?;
    if !folder.is_dir() {
        return Err(Error::refused(
            "The profile and local directories must be real directories.",
        ));
    }
    check_owner(&folder)
}

fn check_owner(file: &Metadata) -> Result<(), Error> {
    if file.uid() != rustix::process::geteuid().as_raw() || file.mode() & 0o022 != 0 {
        return Err(Error::refused(
            "An administrator must check policy ownership and write permissions.",
        ));
    }
    Ok(())
}

pub fn read_policy(path: &Path, trust: Trust) -> Result<Vec<u8>, Error> {
    // Non-blocking, so a named pipe put in place of a profile cannot hang the reader.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = File::from(rustix::fs::open(path, flags, Mode::empty())?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(Error::refused(
            "Only regular policy files with one link are supported.",
        ));
    }
    if trust == Trust::Administrator {
        check_owner(&metadata)?;
    }
    let mut content = Vec::new();
    file.take(SIZE_LIMIT as u64 + 1).read_to_end(&mut content)?;
    if content.len() > SIZE_LIMIT {
        return Err(Error::refused("This profile is too large to edit safely."));
    }
    Ok(content)
}
