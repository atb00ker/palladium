use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, RenameFlags, ResolveFlags, openat2, renameat_with, statat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::restore::lease::Lease;
use crate::linux::{Error, Plan, full_id};

pub(super) const ROOT: &str = "/run/palladium-rootful";
pub(super) const MAX_ASSIGNMENT: u64 = 64 * 1024;
const MAX_TICKET: u64 = 2048;
pub(super) const WINDOW_SECONDS: u64 = 120;

pub(crate) fn open(path: &str, flags: OFlags) -> io::Result<File> {
    Ok(openat2(
        CWD,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?
    .into())
}

pub(crate) fn read(file: &File, max: u64) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(Error::Approval);
    }
    Ok(bytes)
}

pub(super) fn identity(file: &File) -> io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

pub(super) struct RestoreDirectory {
    path: String,
    file: File,
}

#[cfg(test)]
fn restore_owner() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(not(test))]
fn restore_owner() -> u32 {
    0
}

impl RestoreDirectory {
    pub(super) fn open(path: &str) -> Result<Self, Error> {
        let file = open(path, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let meta = file.metadata()?;
        if meta.uid() != restore_owner() || meta.mode() & 0o7777 != 0o700 {
            return Err(Error::Restore);
        }
        Ok(Self {
            path: path.to_owned(),
            file,
        })
    }

    pub(super) fn recheck(&self) -> Result<(), Error> {
        let current = Self::open(&self.path)?;
        if identity(&current.file)? != identity(&self.file)? {
            return Err(Error::Restore);
        }
        Ok(())
    }

    pub(super) fn private(&self, name: &str, flags: OFlags) -> Result<File, Error> {
        self.recheck()?;
        let file = File::from(
            openat2(
                &self.file,
                name,
                flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::from_raw_mode(if flags.contains(OFlags::CREATE) {
                    0o600
                } else {
                    0
                }),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .map_err(|_| Error::Restore)?,
        );
        let meta = file.metadata()?;
        if meta.uid() != restore_owner()
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
            || !meta.is_file()
        {
            return Err(Error::Restore);
        }
        Ok(file)
    }

    pub(super) fn absent(&self, name: &str) -> Result<bool, Error> {
        self.recheck()?;
        match statat(&self.file, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(false),
            Err(Errno::NOENT) => Ok(true),
            Err(_) => Err(Error::Restore),
        }
    }

    pub(super) fn sync(&self) -> Result<(), Error> {
        self.recheck()?;
        self.file.sync_all()?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn remove(&self, name: &str) -> Result<(), Error> {
        self.recheck()?;
        rustix::fs::unlinkat(&self.file, name, AtFlags::empty()).map_err(io::Error::from)?;
        self.sync()
    }

    pub(super) fn publish(
        &self,
        name: &str,
        bytes: &[u8],
        before_rename: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.publish_record(name, bytes, false, before_rename, || self.sync())?;
        Ok(())
    }

    // The caller holds the stable restore lock. In a replacement it checks
    // the original inode and bytes immediately before the atomic rename.
    pub(super) fn publish_record(
        &self,
        name: &str,
        bytes: &[u8],
        replace: bool,
        before_rename: impl FnOnce() -> Result<(), Error>,
        sync_directory: impl FnOnce() -> Result<(), Error>,
    ) -> Result<File, Error> {
        self.publish_record_with(name, replace, |_| Ok(bytes), before_rename, sync_directory)
    }

    // Podman identifies the locked attempt by the same descriptor that is
    // retained across publication and dispatch.
    pub(super) fn publish_record_with<B: AsRef<[u8]>>(
        &self,
        name: &str,
        replace: bool,
        record: impl FnOnce(&File) -> Result<B, Error>,
        before_rename: impl FnOnce() -> Result<(), Error>,
        sync_directory: impl FnOnce() -> Result<(), Error>,
    ) -> Result<File, Error> {
        if self.absent(name)? == replace {
            return Err(Error::Restore);
        }
        let pending = format!(".{name}.pending");
        let mut file = self.private(&pending, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?;
        file.try_lock().map_err(|_| Error::Restore)?;
        let record = record(&file)?;
        let bytes = record.as_ref();
        file.write_all(bytes)?;
        file.sync_all()?;
        before_rename()?;
        self.recheck()?;
        renameat_with(
            &self.file,
            &*pending,
            &self.file,
            name,
            if replace {
                RenameFlags::empty()
            } else {
                RenameFlags::NOREPLACE
            },
        )
        .map_err(|_| Error::Restore)?;
        sync_directory()?;
        let current = self.private(name, OFlags::RDONLY)?;
        if identity(&current)? != identity(&file)? || read(&current, bytes.len() as u64)? != bytes {
            return Err(Error::Restore);
        }
        Ok(file)
    }
}

pub(super) fn parse_assignment(id: &str, bytes: &[u8]) -> Result<(Plan, [u8; 32]), Error> {
    let plan: Plan = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
    if plan.container_id != id || !full_id(&plan.image_id) {
        return Err(Error::Approval);
    }
    Ok((plan, Sha256::digest(bytes).into()))
}

fn private(path: &str) -> Result<File, Error> {
    let file = open(path, OFlags::RDONLY | OFlags::NONBLOCK).map_err(|_| Error::Approval)?;
    let meta = file.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o777 != 0o600 || meta.nlink() != 1 || !meta.is_file() {
        return Err(Error::Approval);
    }
    Ok(file)
}

pub(super) fn seconds() -> Result<u64, Error> {
    fs::read_to_string("/proc/uptime")?
        .split_once('.')
        .and_then(|(whole, _)| whole.parse().ok())
        .ok_or(Error::Approval)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    assignment: [u8; 32],
    socket: [u64; 2],
    deadline: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) lease: Option<Lease>,
    pub(crate) config: Option<[u8; 32]>,
    pub(crate) process: Option<[u64; 3]>,
}

impl Ticket {
    pub(crate) fn check(&self, current: &Assignment) -> Result<(), Error> {
        current.recheck()?;
        current.authorize(self.lease)?;
        if self.assignment != current.digest
            || self.socket != current.plan.engine.endpoint()?.identity()
            || seconds()? >= self.deadline
        {
            return Err(Error::Approval);
        }
        Ok(())
    }
}

pub(crate) struct Assignment {
    lock: File,
    digest: [u8; 32],
    pub(crate) plan: Plan,
}

impl Assignment {
    pub(crate) fn open(id: &str) -> Result<Self, Error> {
        Self::check_directory()?;
        let lock = private(&format!("{ROOT}/{id}.json"))?;
        lock.try_lock().map_err(|_| Error::Approval)?;
        let bytes = read(&lock, MAX_ASSIGNMENT)?;
        let (plan, digest) = parse_assignment(id, &bytes)?;
        Ok(Self { lock, digest, plan })
    }

    fn check_directory() -> Result<(), Error> {
        let directory = open(ROOT, OFlags::DIRECTORY | OFlags::RDONLY)?.metadata()?;
        if directory.uid() != 0 || directory.mode() & 0o777 != 0o700 {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(super) fn release(self) -> Plan {
        self.plan
    }

    pub(super) fn identity(&self) -> io::Result<(u64, u64)> {
        identity(&self.lock)
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub(crate) fn recheck(&self) -> Result<(), Error> {
        self.bytes().map(|_| ())
    }

    pub(super) fn bytes(&self) -> Result<Vec<u8>, Error> {
        Self::check_directory()?;
        let file = private(&self.path("json"))?;
        let bytes = read(&file, MAX_ASSIGNMENT)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if identity(&file)? != identity(&self.lock)? || digest != self.digest {
            return Err(Error::Approval);
        }
        Ok(bytes)
    }

    pub(crate) fn cancel(&self) -> Result<(), Error> {
        self.recheck()?;
        for step in ["armed", "created"] {
            let path = self.path(step);
            if fs::exists(&path)? {
                private(&path)?;
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    fn path(&self, step: &str) -> String {
        format!("{ROOT}/{}.{step}", self.plan.container_id)
    }

    pub(crate) fn require_idle(&self) -> Result<(), Error> {
        for phase in ["armed", "created", "started"] {
            match fs::symlink_metadata(self.path(phase)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(Error::Approval),
            }
        }
        Ok(())
    }

    pub(crate) fn arm(&self, socket: [u64; 2], lease: Option<Lease>) -> Result<(), Error> {
        self.authorize(lease)?;
        self.require_idle()?;
        self.save(
            "armed",
            &Ticket {
                assignment: self.digest,
                socket,
                lease,
                deadline: seconds()? + WINDOW_SECONDS,
                config: None,
                process: None,
            },
        )
    }

    pub(crate) fn save(&self, step: &str, ticket: &Ticket) -> Result<(), Error> {
        let bytes = serde_json::to_vec(ticket).map_err(|_| Error::Approval)?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.path(step))?;
        file.write_all(&bytes)?;
        Ok(())
    }

    pub(crate) fn consume(&self, step: &str) -> Result<Ticket, Error> {
        self.consume_receipt(step).map(|(ticket, _)| ticket)
    }

    pub(crate) fn consume_receipt(&self, step: &str) -> Result<(Ticket, [u8; 32]), Error> {
        let path = self.path(step);
        let file = private(&path)?;
        fs::remove_file(path)?;
        let bytes = read(&file, MAX_TICKET)?;
        let ticket: Ticket = serde_json::from_slice(&bytes).map_err(|_| Error::Approval)?;
        ticket.check(self)?;
        Ok((ticket, Sha256::digest(&bytes).into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_permit_encoding_remains_unchanged() {
        let old = serde_json::json!({
            "assignment":vec![1; 32], "socket":[7, 9], "deadline":120,
            "config":null, "process":null
        });
        let ticket: Ticket = serde_json::from_value(old.clone()).unwrap();
        assert!(ticket.lease.is_none());
        assert_eq!(serde_json::to_value(ticket).unwrap(), old);
    }
}
