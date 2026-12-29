use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::num::NonZeroU16;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use nix::fcntl::OFlag;
use serde::Deserialize;

use crate::ruleset::HostControl;

const MAX_BYTES: u64 = 8192;
const MAX_RULES: usize = 32;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Settings {
    management: Vec<Listener>,
    dhcp: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Listener {
    service: String,
    port: NonZeroU16,
}

type Identity = (String, u64);

pub(super) struct Active {
    listeners: Vec<(Identity, NonZeroU16)>,
    dhcp: Vec<Identity>,
}

impl Settings {
    pub(super) fn read(path: &Path) -> Result<Self, String> {
        let problem = |error: &dyn std::fmt::Display| format!("{}: {error}", path.display());
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(problem(&error)),
        };
        let metadata = file.metadata().map_err(|error| problem(&error))?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(problem(&"Expected a regular root-owned host control file."));
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| problem(&error))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(problem(&"Host control configuration exceeds 8192 bytes."));
        }
        let settings: Self = serde_json::from_slice(&bytes).map_err(|error| problem(&error))?;
        let services = settings
            .management
            .iter()
            .map(|listener| &listener.service)
            .chain(&settings.dhcp);
        if settings.management.len() + settings.dhcp.len() > MAX_RULES
            || !services.clone().all(|service| valid_service(service))
        {
            return Err(problem(&"Use at most 32 dedicated system service entries."));
        }
        Ok(settings)
    }

    pub(super) fn active(&self, root: &Path) -> Active {
        Active {
            listeners: self
                .management
                .iter()
                .filter_map(|listener| {
                    cgroup(root, &listener.service).map(|id| (id, listener.port))
                })
                .collect(),
            dhcp: self
                .dhcp
                .iter()
                .filter_map(|service| cgroup(root, service))
                .collect(),
        }
    }
}

impl Active {
    pub(super) fn identities(&self) -> impl Iterator<Item = &Identity> {
        self.listeners.iter().map(|(id, _)| id).chain(&self.dhcp)
    }

    pub(super) fn generate<T>(&self, render: impl FnOnce(&HostControl<'_>) -> T) -> T {
        let listeners: Vec<_> = self
            .listeners
            .iter()
            .map(|((path, _), port)| (path.as_str(), *port))
            .collect();
        let dhcp: Vec<_> = self.dhcp.iter().map(|(path, _)| path.as_str()).collect();
        render(&HostControl {
            inbound_tcp: &listeners,
            dhcp_clients: &dhcp,
        })
    }
}

fn valid_service(service: &str) -> bool {
    service.strip_suffix(".service").is_some_and(|name| {
        !name.is_empty()
            && name.len() <= 120
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.@".contains(&byte))
    })
}

fn cgroup(root: &Path, service: &str) -> Option<Identity> {
    let path = PathBuf::from("system.slice").join(service);
    let metadata = fs::symlink_metadata(root.join(&path)).ok()?;
    metadata
        .is_dir()
        .then(|| (path.to_string_lossy().into_owned(), metadata.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_dedicated_system_service_names_are_allowed() {
        for service in [
            "sshd.service",
            "ssh@admin.service",
            "NetworkManager.service",
        ] {
            assert!(valid_service(service));
        }
        for service in [
            "/sshd.service",
            "../ssh.service",
            "user.slice",
            "x\".service",
            ".service",
        ] {
            assert!(!valid_service(service));
        }
    }
}
