use std::fmt::Write;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use rustix::fs::{FlockOperation, Mode, OFlags, flock, open, openat};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::api::inventory::installed_pause::{invalid, refused};
use crate::api::inventory::tests::pause::wire::{Held, SourceSet};
use crate::api::inventory::{INVENTORY_CONFIG, digest};

const DOMAIN: &str = "/run/palladium-watch-pause";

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

fn selected(bytes: &[u8]) -> io::Result<(u32, SourceSet)> {
    let config: Config = serde_json::from_slice(bytes)?;
    let [instance] = config.instances.as_slice() else {
        return Err(invalid("fixture requires one configured source"));
    };
    let [binding] = instance.bindings.as_slice() else {
        return Err(invalid("fixture requires one configured binding"));
    };
    let owner = instance.owner_uid;
    let socket = format!("/run/user/{owner}/lab-podman.sock");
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
    ))
}

pub(super) struct Lease {
    directory: File,
    lock: File,
    config: File,
    config_bytes: Vec<u8>,
    pub(super) owner: u32,
    pub(super) sources: Vec<SourceSet>,
}

impl Lease {
    pub(super) fn acquire() -> io::Result<Self> {
        let config = protected(Path::new(INVENTORY_CONFIG), OFlags::RDONLY)?;
        private(&config)?;
        let config_bytes = read(&config, 256 * 1024)?;
        let (owner, source) = selected(&config_bytes)?;
        let directory = protected(Path::new(DOMAIN), OFlags::DIRECTORY | OFlags::RDONLY)?;
        if directory.metadata()?.mode() & 0o7777 != 0o700 {
            return Err(refused("fixture lease directory is not private"));
        }
        let lock = Self::entry(&directory, &format!("{owner}.lock"))?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
        Ok(Self {
            directory,
            lock,
            config,
            config_bytes,
            owner,
            sources: vec![source],
        })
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
        let (owner, source) = selected(config.as_bytes()).unwrap();
        assert_eq!(owner, 1201);
        assert_eq!(source.instance, "pause-proof");
        assert_eq!(
            source.targets,
            ["cf4d2debc57f3bb3820b6270d7583a3f7efdc4c1675034d8f88dac09d6b41ea0"]
        );
        let alternate = config.replace("1201/lab-podman", "1201//lab-podman");
        assert!(selected(alternate.as_bytes()).is_err());
    }
}
