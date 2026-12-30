use std::io::{self, Read};
use std::path::Path;

use serde::Deserialize;

use crate::inventory::config::{Config, Instance, Runtime, full_id, identifier};
use crate::inventory::{CONFIG, runtime};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    Configured,
    Rootful(Runtime),
    Rootless(Runtime, u32),
}

pub(crate) struct StoppedBinding<'a> {
    pub scope: Scope,
    pub instance: &'a str,
    pub target: &'a str,
    pub container: &'a str,
}

impl StoppedBinding<'_> {
    pub(super) fn select(&self, config: Config) -> io::Result<Instance> {
        select(config, self.scope, self.instance)
    }

    pub(super) async fn verify(&self) -> io::Result<()> {
        if !identifier(self.instance) || !full_id(self.target) || !full_id(self.container) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let configured = || self.select(Config::read(Path::new(CONFIG))?);
        let approved = configured()?;
        let snapshot = runtime::snapshot_in(&approved, self.scope).await?;
        if !approved.verifies_stopped(self.target, self.container, &snapshot.rows)?
            || !approved.same_configuration(&configured()?)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

pub(super) fn select(config: Config, scope: Scope, name: &str) -> io::Result<Instance> {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunningBinding {
    instance: String,
    target: String,
    pub(super) container: String,
    pub(super) pid: u32,
    pub(super) started_at: String,
    pub(super) image: String,
    pub(super) socket: [u64; 2],
}

impl RunningBinding {
    pub(super) fn read(input: impl Read) -> io::Result<Self> {
        const LIMIT: u64 = 1024;
        let mut bytes = Vec::new();
        input.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT
            || bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{')
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let request: Self = serde_json::from_slice(&bytes)?;
        if !identifier(&request.instance)
            || [&request.target, &request.container, &request.image]
                .iter()
                .any(|id| !full_id(id))
            || request.pid <= 1
            || !(1..=64).contains(&request.started_at.len())
            || request.started_at.starts_with("0001-")
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(request)
    }

    pub(super) fn matches(
        &self,
        instance: &Instance,
        snapshot: &runtime::Snapshot,
    ) -> io::Result<bool> {
        instance.verifies_binding(&self.target, &self.container, &snapshot.rows, |row| {
            row.running
        })
    }

    pub(super) async fn verify() -> io::Result<()> {
        let request = Self::read(io::stdin().lock())?;
        let configured = || {
            select(
                Config::read(Path::new(CONFIG))?,
                Scope::Rootful(Runtime::Podman),
                &request.instance,
            )
        };
        let approved = configured()?;
        let snapshot = runtime::snapshot_running(&approved, &request).await?;
        if !request.matches(&approved, &snapshot)? || !approved.same_configuration(&configured()?) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}
