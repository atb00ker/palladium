use std::io;
use std::path::Path;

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
        let instance = config
            .instances
            .into_iter()
            .find(|entry| entry.id == self.instance)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if let Scope::Rootful(engine) = self.scope {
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
        if let Scope::Rootless(engine, owner) = self.scope {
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
