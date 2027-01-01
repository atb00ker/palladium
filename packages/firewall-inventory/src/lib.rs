//! Local inventory identity and pinned Unix-socket observations. No admission.
#![cfg(target_os = "linux")]

pub mod config;
pub mod endpoint;
mod podman;

use crate::config::{Binding, Config, Instance, Runtime};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;
use std::time::Duration;

#[cfg(all(feature = "research-podman-create", debug_assertions))]
pub use crate::podman::profile::controller::Sent as PodmanObservation;
#[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
pub use crate::podman::profile::{preflight, verify};
pub use crate::podman::{PodmanStopped, binding_matches, verify_native_row, verify_version};

pub const CONFIG: &str = "/etc/palladium/firewall-inventory.json";
pub const SNAPSHOT_LIMIT: Duration = Duration::from_secs(12);
pub const MAX_LIST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_INSPECT_BYTES: usize = 512 * 1024;
pub const MAX_VERSION_BYTES: usize = 64 * 1024;

pub fn digest(value: &impl Serialize) -> io::Result<String> {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(serde_json::to_vec(value)?) {
        let _ = write!(result, "{byte:02x}");
    }
    Ok(result)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Configured,
    Rootful(Runtime),
    Rootless(Runtime, u32),
}

pub struct StoppedBinding<'a> {
    pub scope: Scope,
    pub instance: &'a str,
    pub target: &'a str,
    pub container: &'a str,
}

impl StoppedBinding<'_> {
    pub fn select(&self, config: Config) -> io::Result<Instance> {
        select(config, self.scope, self.instance)
    }
}

pub fn select(config: Config, scope: Scope, name: &str) -> io::Result<Instance> {
    let instance = config
        .instances
        .into_iter()
        .find(|entry| entry.id == name)
        .ok_or(io::ErrorKind::PermissionDenied)?;
    if let Scope::Rootful(engine) = scope {
        let socket = match engine {
            Runtime::Docker => "/run/docker.sock",
            Runtime::Podman => "/run/podman/podman.sock",
        };
        if instance.runtime != engine
            || instance.owner_uid != 0
            || instance.socket.as_os_str() != socket
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    if let Scope::Rootless(engine, owner) = scope {
        let socket = match engine {
            Runtime::Docker => format!("/run/user/{owner}/docker.sock"),
            Runtime::Podman => format!("/run/user/{owner}/podman/podman.sock"),
        };
        if matches!(owner, 0 | 65534 | u32::MAX)
            || instance.runtime != engine
            || instance.owner_uid != owner
            || instance.socket.as_os_str() != socket.as_str()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(instance)
}

impl Instance {
    pub fn scope(&self) -> (Runtime, &str, u32, &Path) {
        (self.runtime, &self.id, self.owner_uid, &self.socket)
    }

    pub fn same_configuration(&self, current: &Self) -> bool {
        // The target hash uses the socket spelling, while Path equality normalizes it.
        self == current && self.socket.as_os_str() == current.socket.as_os_str()
    }

    pub fn target_id(&self, key: impl Serialize) -> io::Result<String> {
        let (runtime, instance, owner, socket) = self.scope();
        digest(&(
            "palladium.inventory.v1",
            runtime,
            instance,
            owner,
            socket,
            key,
        ))
    }
}

impl Binding {
    pub fn target_key(&self) -> impl Serialize + '_ {
        ("bound", &self.deployment, &self.compose)
    }
}

#[cfg(all(feature = "research-podman-create", debug_assertions))]
pub use crate::podman::profile::{
    PODMAN_EGRESS_FIXTURE, PODMAN_FIXTURE_COMMAND, Setup as PodmanSetup,
    controller::{Ready, Sent},
    preflight::Approval as PodmanApproval,
};
