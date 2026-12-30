use std::fs::File;

use rustix::fs::OFlags;

use crate::linux::Error;
use crate::linux::restore::record::boot_id;
use crate::linux::restore::require_no_tickets;
use crate::linux::store::{self, RestoreDirectory};

pub(super) struct Staged<'a> {
    directory: &'a RestoreDirectory,
    id: &'a str,
    boot: &'a str,
    bytes: &'a [u8],
    file: File,
}

impl<'a> Staged<'a> {
    pub(super) fn lock(
        directory: &'a RestoreDirectory,
        id: &'a str,
        boot: &'a str,
        bytes: &'a [u8],
    ) -> Result<Self, Error> {
        let file = directory.private(&format!("{id}.json"), OFlags::RDONLY)?;
        file.try_lock().map_err(|_| Error::Approval)?;
        Ok(Self {
            directory,
            id,
            boot,
            bytes,
            file,
        })
    }

    fn recheck(&self) -> Result<(), Error> {
        let name = format!("{}.json", self.id);
        let current = self.directory.private(&name, OFlags::RDONLY)?;
        if boot_id()? != self.boot
            || !self.directory.absent(&format!(".{name}.pending"))?
            || store::identity(&current)? != store::identity(&self.file)?
            || store::read(&current, store::MAX_ASSIGNMENT)? != self.bytes
        {
            return Err(Error::Approval);
        }
        require_no_tickets(self.directory, self.id)
    }

    pub(super) fn install<T>(
        &self,
        approved: impl Fn() -> Result<(), Error>,
        inspect: impl Fn() -> Result<(), Error>,
        attach: impl FnOnce() -> Result<(), Error>,
        admit: impl FnOnce() -> Result<T, Error>,
    ) -> Result<(), Error> {
        let recheck = || {
            self.recheck()?;
            approved()
        };
        recheck()?;
        inspect()?;
        recheck()?;
        attach()?;
        // Never retire after a partial installation or failed observation.
        inspect()?;
        let _admission = admit()?;
        recheck()
    }
}
