use std::collections::{BTreeMap, BTreeSet};
use std::io;

use palladium_firewall_inventory::{
    MAX_INSPECT_BYTES, MAX_LIST_BYTES, MAX_VERSION_BYTES, SNAPSHOT_LIMIT,
};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::inventory::config::{Instance, Runtime, Slot, full_id, identifier};
use crate::inventory::endpoint::Endpoint;
use crate::inventory::verify::RunningBinding;
use crate::inventory::{Observation, Scope, digest};

pub(super) mod image_repository;
pub(super) mod inhibited_docker;
pub(super) mod podman_stopped;

const MAX_CONTAINERS: usize = 512;
const MAX_EVENT_BYTES: usize = 128 * 1024;

#[derive(Deserialize)]
struct Version {
    #[serde(rename = "Components")]
    components: Vec<Component>,
}

#[derive(Deserialize)]
struct Component {
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Deserialize)]
struct Summary {
    #[serde(rename = "Id")]
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspection {
    id: String,
    name: String,
    image: String,
    config: Metadata,
    state: Lifecycle,
    host_config: Host,
    network_settings: Network,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(rename = "Labels")]
    labels: Option<Labels>,
}

#[derive(Deserialize)]
struct Labels {
    #[serde(rename = "com.docker.compose.project")]
    project: Option<String>,
    #[serde(rename = "com.docker.compose.service")]
    service: Option<String>,
    #[serde(rename = "com.docker.compose.container-number")]
    replica: Option<String>,
    #[serde(rename = "com.docker.compose.oneoff")]
    oneoff: Option<String>,
}

impl Labels {
    fn slot(self) -> Option<Slot> {
        if !self.oneoff?.eq_ignore_ascii_case("false") {
            return None;
        }
        let project = self.project?;
        let service = self.service?;
        let replica: u32 = self.replica?.parse().ok()?;
        (identifier(&project) && identifier(&service) && replica > 0).then_some(Slot {
            project,
            service,
            replica,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Lifecycle {
    status: String,
    started_at: String,
    pid: u32,
}

#[derive(Deserialize)]
struct RunningFlags {
    #[serde(rename = "State")]
    state: RunningLifecycle,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RunningLifecycle {
    running: bool,
    paused: bool,
    dead: bool,
    restarting: bool,
}

impl RunningFlags {
    fn confirms_running(bytes: &[u8]) -> bool {
        serde_json::from_slice::<Self>(bytes).is_ok_and(|flags| {
            let state = flags.state;
            state.running && !state.paused && !state.dead && !state.restarting
        })
    }
}

#[derive(Deserialize)]
struct Host {
    #[serde(rename = "NetworkMode")]
    mode: String,
}

#[derive(Deserialize, Serialize)]
struct Network {
    #[serde(rename = "SandboxID")]
    sandbox_id: Option<String>,
    #[serde(rename = "SandboxKey")]
    sandbox_key: Option<String>,
    #[serde(rename = "Networks")]
    networks: Option<BTreeMap<String, Link>>,
}

#[derive(Deserialize, Serialize)]
struct Link {
    #[serde(rename = "NetworkID")]
    network: Option<String>,
    #[serde(rename = "EndpointID")]
    endpoint: Option<String>,
    #[serde(rename = "IPAddress")]
    address: Option<String>,
    #[serde(rename = "GlobalIPv6Address")]
    address6: Option<String>,
}

impl Inspection {
    fn matches_running(&self, running: &RunningBinding) -> bool {
        self.id == running.container
            && self.state.status == "running"
            && self.state.pid == running.pid
            && self.state.started_at == running.started_at
            && self.image.strip_prefix("sha256:").unwrap_or(&self.image) == running.image
    }

    fn observation(self, expected: &str) -> io::Result<Observation> {
        let name = self.name.strip_prefix('/').unwrap_or(&self.name);
        let running = match self.state.status.as_str() {
            "running" if self.state.pid > 0 && !self.state.started_at.is_empty() => true,
            "created" | "exited" | "dead" | "paused" | "restarting" | "removing" | "stopped"
            | "configured" => false,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if self.id != expected || !identifier(name) || self.image.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let stopped = self.state.pid == 0
            && matches!(
                self.state.status.as_str(),
                "created" | "exited" | "stopped" | "configured"
            );
        let stamp = digest(&(
            self.id.as_str(),
            self.image,
            self.state,
            self.host_config.mode,
            self.network_settings,
        ))?;
        Ok(Observation {
            id: self.id,
            display_name: name.to_owned(),
            slot: self.config.labels.and_then(Labels::slot),
            running,
            stopped,
            stamp,
        })
    }
}

pub(crate) fn decode(bytes: &[u8], expected: &str) -> io::Result<Observation> {
    let inspect: Inspection = serde_json::from_slice(bytes)?;
    inspect.observation(expected)
}

fn api(runtime: Runtime) -> &'static str {
    match runtime {
        Runtime::Docker => "/v1.44",
        Runtime::Podman => "/v1.41",
    }
}

pub(crate) struct Snapshot {
    pub socket: (u64, u64, i64, i64),
    pub rows: Vec<Observation>,
}

pub(crate) async fn changed(
    instance: &Instance,
    previous: Option<&Snapshot>,
    since: u64,
    until: u64,
) -> io::Result<bool> {
    let path = format!(
        "{}/events?since={since}&until={until}",
        api(instance.runtime)
    );
    let endpoint = Endpoint::pin(instance)?;
    let socket = endpoint.identity()?;
    if previous.is_none_or(|snapshot| snapshot.socket != socket) {
        return Ok(true);
    }
    let events = endpoint.get(&path, MAX_EVENT_BYTES).await?;
    Ok(!events.is_empty() || Endpoint::pin(instance)?.identity()? != socket)
}

pub(crate) async fn snapshot(instance: &Instance) -> io::Result<Snapshot> {
    snapshot_in(instance, Scope::Configured).await
}

pub(super) async fn snapshot_in(instance: &Instance, scope: Scope) -> io::Result<Snapshot> {
    timeout(SNAPSHOT_LIMIT, collect(instance, scope, None))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

pub(super) async fn snapshot_running(
    instance: &Instance,
    running: &RunningBinding,
) -> io::Result<Snapshot> {
    timeout(
        SNAPSHOT_LIMIT,
        collect(instance, Scope::Rootful(Runtime::Podman), Some(running)),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

async fn verify_engine(endpoint: &Endpoint<'_>, runtime: Runtime, scope: Scope) -> io::Result<()> {
    let version: Version =
        serde_json::from_slice(&endpoint.get("/version", MAX_VERSION_BYTES).await?)?;
    let engine = match runtime {
        Runtime::Docker => "Engine",
        Runtime::Podman => "Podman Engine",
    };
    let mut engines = version
        .components
        .iter()
        .map(|part| part.name.as_str())
        .filter(|name| matches!(*name, "Engine" | "Podman Engine"));
    let matches_engine = match scope {
        Scope::Configured => engines.any(|name| name == engine),
        Scope::Rootful(expected) | Scope::Rootless(expected, _) => {
            expected == runtime && engines.eq([engine])
        }
    };
    if !matches_engine {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

async fn collect(
    instance: &Instance,
    scope: Scope,
    running: Option<&RunningBinding>,
) -> io::Result<Snapshot> {
    let endpoint = Endpoint::pin(instance)?;
    let socket = endpoint.identity_for(scope)?;
    if running.is_some_and(|expected| expected.socket != [socket.0, socket.1]) {
        return Err(io::ErrorKind::NotConnected.into());
    }
    verify_engine(&endpoint, instance.runtime, scope).await?;
    let base = api(instance.runtime);
    let list = endpoint
        .get(&format!("{base}/containers/json?all=1"), MAX_LIST_BYTES)
        .await?;
    let summaries: Vec<Summary> = serde_json::from_slice(&list)?;
    if summaries.len() > MAX_CONTAINERS {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut ids = BTreeSet::new();
    let mut rows = Vec::new();
    for summary in &summaries {
        if !full_id(&summary.id) || !ids.insert(&summary.id) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let path = format!("{base}/containers/{}/json", summary.id);
        let data = endpoint.get(&path, MAX_INSPECT_BYTES).await?;
        let inspect: Inspection = serde_json::from_slice(&data)?;
        if running.is_some_and(|expected| {
            expected.container == summary.id
                && !(inspect.matches_running(expected) && RunningFlags::confirms_running(&data))
        }) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut row = inspect.observation(&summary.id)?;
        row.stamp = digest(&(socket, row.stamp))?;
        rows.push(row);
    }
    if Endpoint::pin(instance)?.identity_for(scope)? != socket {
        return Err(io::ErrorKind::NotConnected.into());
    }
    Ok(Snapshot { socket, rows })
}
