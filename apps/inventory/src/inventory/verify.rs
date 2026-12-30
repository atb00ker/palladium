use std::io::{self, Read};
use std::path::Path;

use serde::Deserialize;

use crate::inventory::config::{Config, Instance, Runtime, full_id, identifier};
use crate::inventory::{CONFIG, Reconcile, Scope, StoppedBinding, runtime};
use palladium_firewall_inventory::select;

pub(super) async fn stopped(binding: &StoppedBinding<'_>) -> io::Result<()> {
    if !identifier(binding.instance) || !full_id(binding.target) || !full_id(binding.container) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let configured = || binding.select(Config::read(Path::new(CONFIG))?);
    let approved = configured()?;
    let snapshot = runtime::snapshot_in(&approved, binding.scope).await?;
    if !approved.verifies_stopped(binding.target, binding.container, &snapshot.rows)?
        || !approved.same_configuration(&configured()?)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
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
