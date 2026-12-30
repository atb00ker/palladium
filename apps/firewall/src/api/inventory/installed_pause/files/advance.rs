//! The resume child publishes exactly one generation inside the pinned lab directory.
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;

use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, openat, renameat_with, unlinkat};

use crate::api::inventory::installed_pause::files::{Lease, identity, read};
use crate::api::inventory::installed_pause::{invalid, refused};
use crate::api::inventory::tests::pause::wire::Held;

impl Lease {
    pub(in crate::api::inventory::installed_pause) fn advance(
        &self,
        old: &Held,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<Held> {
        check()?;
        let next = publish(&self.directory, self.owner, old, check)?;
        if self.current()? != next {
            return Err(refused("published generation changed"));
        }
        Ok(next)
    }
}

fn publish(
    directory: &File,
    owner: u32,
    old: &Held,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Held> {
    let generation = old
        .generation
        .checked_add(1)
        .ok_or_else(|| invalid("generation exhausted"))?;
    let name = format!("{owner}.generation");
    let staging = format!("{name}.pending");
    let checked = |path: &str| -> io::Result<File> {
        let marker: File = openat(
            directory,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?
        .into();
        if identity(&marker)? != old.marker
            || read(&marker, 21)? != format!("{}\n", old.generation).as_bytes()
        {
            return Err(refused("generation to replace changed"));
        }
        Ok(marker)
    };
    let original = checked(&name)?;
    let mut next: File = openat(
        directory,
        &staging,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )?
    .into();
    let meta = next.metadata()?;
    if identity(directory)? != old.directory
        || meta.uid() != original.metadata()?.uid()
        || !meta.is_file()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.dev() != old.marker.0
    {
        return Err(refused("invalid staged generation"));
    }
    writeln!(next, "{generation}")?;
    next.sync_all()?;
    check()?;
    // Keep both inodes open. Verify the displaced marker before removing it.
    renameat_with(directory, &staging, directory, &name, RenameFlags::EXCHANGE)?;
    checked(&staging)?;
    unlinkat(directory, &staging, AtFlags::empty())?;
    directory.sync_all()?;
    Ok(Held {
        marker: identity(&next)?,
        generation,
        ..old.clone()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;

    #[test]
    fn advances_once_and_rejects_lost_ownership_without_replacing_the_marker() -> io::Result<()> {
        for lost in [false, true] {
            let temp = tempfile::tempdir()?;
            let dir = File::open(temp.path())?;
            let path = temp.path().join("1201.generation");
            fs::write(&path, "1\n")?;
            let original = File::open(&path)?;
            let old = Held {
                directory: identity(&dir)?,
                lock: (1, 2),
                marker: identity(&original)?,
                generation: 1,
            };
            let exhausted = Held {
                generation: u64::MAX,
                ..old.clone()
            };
            assert!(publish(&dir, 1201, &exhausted, || Ok(())).is_err());
            let result = publish(&dir, 1201, &old, || {
                if lost {
                    Err(refused("lost ownership"))
                } else {
                    Ok(())
                }
            });
            if lost {
                assert!(result.is_err());
                assert_eq!(identity(&File::open(&path)?)?, old.marker);
                assert_eq!(fs::read(&path)?, b"1\n");
            } else {
                let next = result?;
                assert_eq!(next.generation, 2);
                assert_ne!(next.marker, old.marker);
                assert_eq!(identity(&File::open(&path)?)?, next.marker);
                assert_eq!(fs::read(&path)?, b"2\n");
                assert!(!temp.path().join("1201.generation.pending").exists());
            }
            assert!(publish(&dir, 1201, &old, || Ok(())).is_err());
        }
        Ok(())
    }
}
