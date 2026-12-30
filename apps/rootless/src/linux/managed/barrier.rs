use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;

use rustix::fs::{Mode, OFlags, RenameFlags, ResolveFlags, openat2, renameat_with};

use crate::linux::Error;
use crate::linux::managed::{STATE, require};
use crate::linux::peer::{identity, open};
use crate::linux::store::read;

fn entry(directory: &File, name: &str, flags: OFlags) -> Result<File, Error> {
    let mode = if flags.contains(OFlags::CREATE) {
        Mode::from_raw_mode(0o600)
    } else {
        Mode::empty()
    };
    Ok(openat2(
        directory,
        name,
        flags | OFlags::CLOEXEC,
        mode,
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH,
    )?
    .into())
}

fn directory() -> Result<File, Error> {
    let file = open(STATE, OFlags::DIRECTORY | OFlags::RDONLY)?;
    let meta = file.metadata()?;
    require(meta.uid() == 0 && meta.mode() & 0o7777 == 0o700)?;
    Ok(file)
}

pub(super) struct Barrier {
    dir: File,
    name: String,
    pending: String,
}

impl Barrier {
    pub(super) fn fresh(uid: u32) -> Result<Self, Error> {
        Self::reserve(directory()?, uid)
    }

    fn reserve(dir: File, uid: u32) -> Result<Self, Error> {
        let name = format!("{uid}.inhibited");
        let pending = format!(".{name}.pending");
        for path in [&name, &pending] {
            match entry(&dir, path, OFlags::PATH) {
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(Error::Approval),
            }
        }
        Ok(Self { dir, name, pending })
    }

    pub(super) fn persist(&self, bytes: &[u8]) -> Result<File, Error> {
        // Leave an interrupted write in place. Neither a partial nor an unknown
        // barrier is ever adopted, replaced, or cleaned up by this command.
        let mut file = entry(
            &self.dir,
            &self.pending,
            OFlags::CREATE | OFlags::WRONLY | OFlags::EXCL,
        )?;
        file.write_all(bytes)?;
        file.sync_all()?;
        self.dir.sync_all()?;
        self.matches(&self.pending, &file, bytes)?;
        renameat_with(
            &self.dir,
            self.pending.as_str(),
            &self.dir,
            self.name.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        self.dir.sync_all()?;
        self.matches(&self.name, &file, bytes)?;
        Ok(file)
    }

    fn matches(&self, name: &str, held: &File, bytes: &[u8]) -> Result<(), Error> {
        let current = entry(&self.dir, name, OFlags::RDONLY | OFlags::NONBLOCK)?;
        let meta = current.metadata()?;
        require(
            meta.is_file()
                && meta.uid() == self.dir.metadata()?.uid()
                && meta.mode() & 0o7777 == 0o600
                && meta.nlink() == 1
                && identity(&meta) == identity(&held.metadata()?)
                && read(&current, bytes.len() as u64)? == bytes,
        )
    }

    pub(super) fn verify(&self, held: &File, bytes: &[u8]) -> Result<(), Error> {
        require(identity(&directory()?.metadata()?) == identity(&self.dir.metadata()?))?;
        self.matches(&self.name, held, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn exclusive_persistence_never_adopts_an_interruption_or_a_replacement() {
        let dir = std::env::temp_dir().join(format!("palladium-barrier-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let reserve = || Barrier::reserve(File::open(&dir).unwrap(), 123);
        let barrier = reserve().unwrap();
        fs::write(dir.join(&barrier.pending), b"partial").unwrap();
        assert!(reserve().is_err());
        assert!(barrier.persist(b"new").is_err());
        assert_eq!(fs::read(dir.join(&barrier.pending)).unwrap(), b"partial");
        fs::remove_file(dir.join(&barrier.pending)).unwrap();
        let held = barrier.persist(b"original").unwrap();
        assert!(reserve().is_err());
        assert!(barrier.persist(b"other").is_err());
        assert_eq!(fs::read(dir.join(&barrier.name)).unwrap(), b"original");
        fs::remove_file(dir.join(&barrier.name)).unwrap();
        fs::write(dir.join(&barrier.name), b"original").unwrap();
        assert!(barrier.matches(&barrier.name, &held, b"original").is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
