mod advance;

use std::fmt::Write;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, Mode, OFlags, flock, open, openat};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::api::inventory::installed_pause::{Mode as ProbeMode, invalid, refused, remaining};
use crate::api::inventory::tests::pause::wire::{Held, SourceSet};
use crate::api::inventory::{INVENTORY_CONFIG, digest};

const DOMAIN: &str = "/run/palladium-watch-pause";
const LIVE_MARKER: &str = "state-live";

pub(super) fn identity(file: &File) -> io::Result<(u64, u64)> {
    let info = file.metadata()?;
    Ok((info.dev(), info.ino()))
}

pub(super) fn protected(path: &Path, flags: OFlags) -> io::Result<File> {
    let directory = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut file: File = open("/", directory, Mode::empty())?.into();
    let mut components = path.components().peekable();
    if components.next() != Some(Component::RootDir) {
        return Err(refused("fixture path is not absolute"));
    }
    while let Some(Component::Normal(name)) = components.next() {
        let flags = if components.peek().is_some() {
            directory
        } else {
            flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC
        };
        file = openat(&file, name, flags, Mode::empty())?.into();
        let info = file.metadata()?;
        if info.uid() != 0 || info.mode() & 0o022 != 0 {
            return Err(refused("fixture path has an unprotected component"));
        }
        if components.peek().is_none() {
            return Ok(file);
        }
    }
    Err(refused("fixture path has an invalid component"))
}

fn private(file: &File) -> io::Result<()> {
    let info = file.metadata()?;
    if !info.is_file() || info.uid() != 0 || info.nlink() != 1 || info.mode() & 0o7777 != 0o600 {
        return Err(refused("fixture input is not a private regular file"));
    }
    Ok(())
}

fn read(file: &File, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid("fixture input exceeded its bound"));
    }
    Ok(bytes)
}

pub(super) fn exact(path: &str, content: &[u8], require_private: bool) -> io::Result<()> {
    let file = protected(Path::new(path), OFlags::RDONLY)?;
    if require_private {
        private(&file)?;
    } else if !file.metadata()?.is_file() {
        return Err(refused("fixture input is not a regular file"));
    }
    if read(&file, content.len() as u64)? != content {
        return Err(refused("fixture input did not match its prepared form"));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    instances: Vec<Instance>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Instance {
    id: String,
    runtime: String,
    owner_uid: u32,
    socket: String,
    bindings: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    deployment: String,
    container_id: String,
}

fn label(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

fn selected(bytes: &[u8], mode: ProbeMode) -> io::Result<(u32, SourceSet, String)> {
    let config: Config = serde_json::from_slice(bytes)?;
    let [instance] = config.instances.as_slice() else {
        return Err(invalid("fixture requires one configured source"));
    };
    let [binding] = instance.bindings.as_slice() else {
        return Err(invalid("fixture requires one configured binding"));
    };
    let owner = instance.owner_uid;
    let socket = match mode {
        ProbeMode::Offline => format!("/run/user/{owner}/lab-podman.sock"),
        ProbeMode::Live | ProbeMode::Trial | ProbeMode::Acknowledgment | ProbeMode::Resume => {
            format!("/run/user/{owner}/podman/podman.sock")
        }
    };
    if config.version != 1
        || owner == 0
        || owner == u32::MAX
        || instance.runtime != "podman"
        || instance.socket != socket
        || !label(&instance.id)
        || !label(&binding.deployment)
        || !digest(&binding.container_id)
    {
        return Err(invalid("fixture config is outside its exact Podman scope"));
    }
    // The producer uses the literal socket spelling and this explicit binding key.
    let input = serde_json::to_vec(&(
        "palladium.inventory.v1",
        "podman",
        &instance.id,
        owner,
        &instance.socket,
        ("bound", &binding.deployment, None::<()>),
    ))?;
    let mut target = String::with_capacity(64);
    for byte in Sha256::digest(input) {
        let _ = write!(target, "{byte:02x}");
    }
    Ok((
        owner,
        SourceSet {
            instance: instance.id.clone(),
            targets: vec![target],
        },
        binding.container_id.clone(),
    ))
}

pub(super) struct Lease {
    directory: File,
    lock: File,
    config: File,
    config_bytes: Vec<u8>,
    live_marker: Option<(File, String)>,
    pub(super) owner: u32,
    pub(super) sources: Vec<SourceSet>,
}

impl Lease {
    pub(super) fn open(mode: ProbeMode) -> io::Result<Self> {
        let config = protected(Path::new(INVENTORY_CONFIG), OFlags::RDONLY)?;
        private(&config)?;
        let config_bytes = read(&config, 256 * 1024)?;
        let (owner, source, subject) = selected(&config_bytes, mode)?;
        let directory = protected(Path::new(DOMAIN), OFlags::DIRECTORY | OFlags::RDONLY)?;
        if directory.metadata()?.mode() & 0o7777 != 0o700 {
            return Err(refused("fixture lease directory is not private"));
        }
        let lock = Self::entry(&directory, &format!("{owner}.lock"))?;
        let live_marker = match mode {
            ProbeMode::Offline => {
                flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
                None
            }
            ProbeMode::Live | ProbeMode::Trial | ProbeMode::Acknowledgment | ProbeMode::Resume => {
                let marker = Self::entry(&directory, LIVE_MARKER)?;
                let expected = format!("{subject}\n");
                if read(&marker, expected.len() as u64)? != expected.as_bytes() {
                    return Err(refused(
                        "live fixture subject did not match the independent ID",
                    ));
                }
                Some((marker, expected))
            }
        };
        Ok(Self {
            directory,
            lock,
            config,
            config_bytes,
            live_marker,
            owner,
            sources: vec![source],
        })
    }

    pub(super) fn descriptor(&self) -> i32 {
        self.lock.as_raw_fd()
    }

    pub(super) fn unlock(&self) -> io::Result<()> {
        Ok(flock(&self.lock, FlockOperation::Unlock)?)
    }

    pub(super) fn require_contention(&self) -> io::Result<()> {
        match flock(&self.lock, FlockOperation::NonBlockingLockExclusive) {
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(()),
            Err(error) => Err(error.into()),
            Ok(()) => {
                flock(&self.lock, FlockOperation::Unlock)?;
                Err(refused("live worker did not retain the shared lease"))
            }
        }
    }

    pub(super) fn acquire_after_release(&self, deadline: Instant) -> io::Result<()> {
        loop {
            let budget = remaining(deadline)?;
            match flock(&self.lock, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return remaining(deadline).map(|_| ()),
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    thread::sleep(budget.min(Duration::from_millis(10)));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn entry(directory: &File, name: &str) -> io::Result<File> {
        let file: File = openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?
        .into();
        private(&file)?;
        Ok(file)
    }

    pub(super) fn current(&self) -> io::Result<Held> {
        let config = protected(Path::new(INVENTORY_CONFIG), OFlags::RDONLY)?;
        private(&config)?;
        let directory = protected(Path::new(DOMAIN), OFlags::DIRECTORY | OFlags::RDONLY)?;
        let lock = Self::entry(&directory, &format!("{}.lock", self.owner))?;
        if identity(&config)? != identity(&self.config)?
            || read(&config, 256 * 1024)? != self.config_bytes
            || directory.metadata()?.mode() & 0o7777 != 0o700
            || identity(&directory)? != identity(&self.directory)?
            || identity(&lock)? != identity(&self.lock)?
        {
            return Err(refused("fixture config or exclusive lease changed"));
        }
        if let Some((saved, expected)) = &self.live_marker {
            let current = Self::entry(&directory, LIVE_MARKER)?;
            if identity(&current)? != identity(saved)?
                || read(&current, expected.len() as u64)? != expected.as_bytes()
            {
                return Err(refused("live fixture subject marker changed"));
            }
        }
        let marker = Self::entry(&directory, &format!("{}.generation", self.owner))?;
        let bytes = read(&marker, 21)?;
        let generation = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|digits| digits.parse::<u64>().ok())
            .ok_or_else(|| invalid("invalid generation marker"))?;
        if bytes != format!("{generation}\n").as_bytes() {
            return Err(invalid("generation marker is not canonical"));
        }
        Ok(Held {
            directory: identity(&directory)?,
            lock: identity(&lock)?,
            marker: identity(&marker)?,
            generation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_binding_derives_the_literal_fixture_target() {
        let config = r#"{"version":1,"instances":[{"id":"pause-proof","runtime":"podman","owner_uid":1201,"socket":"/run/user/1201/lab-podman.sock","bindings":[{"deployment":"worker","container_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}]}"#;
        let (owner, source, _) = selected(config.as_bytes(), ProbeMode::Offline).unwrap();
        assert_eq!(owner, 1201);
        assert_eq!(source.instance, "pause-proof");
        assert_eq!(
            source.targets,
            ["cf4d2debc57f3bb3820b6270d7583a3f7efdc4c1675034d8f88dac09d6b41ea0"]
        );
        let alternate = config.replace("1201/lab-podman", "1201//lab-podman");
        assert!(selected(alternate.as_bytes(), ProbeMode::Offline).is_err());
        let live = config.replace("lab-podman.sock", "podman/podman.sock");
        let (_, live_source, subject) = selected(live.as_bytes(), ProbeMode::Live).unwrap();
        assert_ne!(source.targets, live_source.targets);
        assert_eq!(subject, "a".repeat(64));
        assert!(selected(config.as_bytes(), ProbeMode::Live).is_err());
    }
}
