use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::{Error, Plan, full_id};

const ROOT: &str = "/run/palladium-rootful";
const MAX_ASSIGNMENT: u64 = 64 * 1024;
const MAX_TICKET: u64 = 2048;
const WINDOW_SECONDS: u64 = 120;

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

fn private(path: &str) -> Result<File, Error> {
    let file = open(path, OFlags::RDONLY | OFlags::NONBLOCK).map_err(|_| Error::Approval)?;
    let meta = file.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o777 != 0o600 || meta.nlink() != 1 || !meta.is_file() {
        return Err(Error::Approval);
    }
    Ok(file)
}

fn seconds() -> Result<u64, Error> {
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
    pub(crate) config: Option<[u8; 32]>,
    pub(crate) process: Option<[u64; 3]>,
}

impl Ticket {
    pub(crate) fn check(&self, current: &Assignment) -> Result<(), Error> {
        current.recheck()?;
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
        let plan: Plan = serde_json::from_slice(&bytes).map_err(|_| Error::Approval)?;
        if plan.container_id != id || !full_id(&plan.image_id) {
            return Err(Error::Approval);
        }
        Ok(Self {
            lock,
            digest: Sha256::digest(bytes).into(),
            plan,
        })
    }

    fn check_directory() -> Result<(), Error> {
        let directory = open(ROOT, OFlags::DIRECTORY | OFlags::RDONLY)?.metadata()?;
        if directory.uid() != 0 || directory.mode() & 0o777 != 0o700 {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub(crate) fn recheck(&self) -> Result<(), Error> {
        Self::check_directory()?;
        let file = private(&self.path("json"))?;
        let current = file.metadata()?;
        let locked = self.lock.metadata()?;
        let digest: [u8; 32] = Sha256::digest(read(&file, MAX_ASSIGNMENT)?).into();
        if (current.dev(), current.ino()) != (locked.dev(), locked.ino()) || digest != self.digest {
            return Err(Error::Approval);
        }
        Ok(())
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
        for phase in ["armed", "created"] {
            match fs::symlink_metadata(self.path(phase)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err(Error::Approval),
            }
        }
        Ok(())
    }

    pub(crate) fn arm(&self, socket: [u64; 2]) -> Result<(), Error> {
        self.require_idle()?;
        self.save(
            "armed",
            &Ticket {
                assignment: self.digest,
                socket,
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
        let path = self.path(step);
        let file = private(&path)?;
        fs::remove_file(path)?;
        let ticket: Ticket =
            serde_json::from_slice(&read(&file, MAX_TICKET)?).map_err(|_| Error::Approval)?;
        ticket.check(self)?;
        Ok(ticket)
    }
}
