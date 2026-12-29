use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde::{Deserialize, Serialize};

const CONFIG_LIMIT: u64 = 256 * 1024;
const MAX_INSTANCES: usize = 16;
const MAX_BINDINGS: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Runtime {
    Docker,
    Podman,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    version: u8,
    pub instances: Vec<Instance>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Instance {
    pub id: String,
    pub runtime: Runtime,
    pub owner_uid: u32,
    pub socket: PathBuf,
    #[serde(default)]
    pub bindings: Vec<Binding>,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub deployment: String,
    pub container_id: String,
    pub compose: Option<Slot>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Slot {
    pub project: String,
    pub service: String,
    pub replica: u32,
}

pub(crate) fn open(path: &Path, flags: OFlags) -> io::Result<File> {
    Ok(openat2(
        CWD,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?
    .into())
}

pub(crate) fn full_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(crate) fn identifier(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}

impl Instance {
    fn valid(&self) -> bool {
        let path = &self.socket;
        let in_scope = if self.owner_uid == 0 {
            path.starts_with("/run") && !path.starts_with("/run/user")
        } else {
            self.owner_uid != u32::MAX && path.starts_with(format!("/run/user/{}", self.owner_uid))
        };
        if !identifier(&self.id)
            || !in_scope
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return false;
        }
        let mut deployments = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut slots = BTreeSet::new();
        self.bindings.len() <= MAX_BINDINGS
            && self.bindings.iter().all(|binding| {
                identifier(&binding.deployment)
                    && deployments.insert(&binding.deployment)
                    && full_id(&binding.container_id)
                    && ids.insert(&binding.container_id)
                    && binding.compose.as_ref().is_none_or(|slot| {
                        identifier(&slot.project)
                            && identifier(&slot.service)
                            && slot.replica > 0
                            && slots.insert(slot)
                    })
            })
    }
}

impl Config {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        let config: Self = serde_json::from_slice(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
        let mut ids = BTreeSet::new();
        let mut paths = BTreeSet::new();
        if config.version != 1
            || config.instances.len() > MAX_INSTANCES
            || !config
                .instances
                .iter()
                .all(|entry| entry.valid() && ids.insert(&entry.id) && paths.insert(&entry.socket))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(config)
    }

    pub fn read(path: &Path) -> io::Result<Self> {
        let file = open(path, OFlags::RDONLY | OFlags::NONBLOCK)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        file.take(CONFIG_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > CONFIG_LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Self::parse(&bytes)
    }
}
