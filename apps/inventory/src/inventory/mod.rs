//! Standalone Linux discovery. A binding identifies a policy target, never enforcement.

mod config;
mod endpoint;
mod runtime;
mod stream;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;

use crate::inventory::config::{Binding, Config, Instance, Runtime, Slot, full_id, identifier};

const CONFIG: &str = "/etc/palladium/firewall-inventory.json";
const PERIOD: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_secs(3);

fn digest(value: &impl Serialize) -> io::Result<String> {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(serde_json::to_vec(value)?) {
        let _ = write!(result, "{byte:02x}");
    }
    Ok(result)
}

struct Observation {
    id: String,
    display_name: String,
    slot: Option<Slot>,
    running: bool,
    stopped: bool,
    stamp: String,
}

#[derive(Serialize)]
struct Target {
    kind: &'static str,
    id: String,
}

#[derive(Serialize)]
pub(crate) struct Workload {
    target: Target,
    instance: String,
    runtime: Runtime,
    owner_uid: u32,
    display_name: String,
    incarnation: Option<String>,
    coverage: &'static str,
    reason: &'static str,
}

#[derive(Default, Serialize)]
struct Report {
    revision: String,
    endpoints: BTreeMap<String, &'static str>,
    workloads: Vec<Workload>,
}

impl Instance {
    fn scope(&self) -> (Runtime, &str, u32, &Path) {
        (self.runtime, &self.id, self.owner_uid, &self.socket)
    }

    fn same_configuration(&self, current: &Self) -> bool {
        // The target hash uses the socket spelling, while Path equality normalizes it.
        self == current && self.socket.as_os_str() == current.socket.as_os_str()
    }

    fn target_id(&self, key: impl Serialize) -> io::Result<String> {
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

    fn workload(
        &self,
        key: impl Serialize,
        name: &str,
        incarnation: Option<String>,
        reason: &'static str,
    ) -> io::Result<Workload> {
        Ok(Workload {
            target: Target {
                kind: "container",
                id: self.target_id(key)?,
            },
            instance: self.id.clone(),
            runtime: self.runtime,
            owner_uid: self.owner_uid,
            display_name: name.to_owned(),
            coverage: if incarnation.is_some() {
                "unsupported"
            } else {
                "offline"
            },
            incarnation,
            reason,
        })
    }

    fn reconcile(&self, observed: Option<&[Observation]>, epoch: u64) -> io::Result<Vec<Workload>> {
        let rows = observed.unwrap_or_default();
        let mut result = Vec::new();
        let mut claimed = BTreeSet::new();
        for binding in &self.bindings {
            let exact = rows.iter().find(|row| row.id == binding.container_id);
            let verified = exact.filter(|row| binding.matches_slot(row, rows));
            let key = binding.target_key();
            if let Some(row) = verified {
                claimed.insert(&row.id);
                result.push(self.live(key, row, epoch, true)?);
            } else {
                let reason = if observed.is_none() {
                    "runtime_offline"
                } else if exact.is_some()
                    || binding.compose.is_some()
                        && rows.iter().any(|row| row.slot == binding.compose)
                {
                    "repair_binding"
                } else {
                    "missing_container"
                };
                result.push(self.workload(key, &binding.deployment, None, reason)?);
            }
        }
        for row in rows {
            if !claimed.contains(&row.id) {
                result.push(self.live(("unbound", &row.id), row, epoch, false)?);
            }
        }
        Ok(result)
    }

    fn verifies_stopped(
        &self,
        target: &str,
        container: &str,
        rows: &[Observation],
    ) -> io::Result<bool> {
        let Some(binding) = self
            .bindings
            .iter()
            .find(|binding| binding.container_id == container)
        else {
            return Ok(false);
        };
        Ok(self.target_id(binding.target_key())? == target
            && rows
                .iter()
                .any(|row| row.id == container && row.stopped && binding.matches_slot(row, rows)))
    }

    fn live(
        &self,
        key: impl Serialize,
        row: &Observation,
        epoch: u64,
        bound: bool,
    ) -> io::Result<Workload> {
        let incarnation = row
            .running
            .then(|| digest(&(self.scope(), epoch, &row.stamp)))
            .transpose()?;
        let reason = if !bound {
            "unbound"
        } else if !row.running {
            "container_stopped"
        } else {
            "first_packet_unverified"
        };
        self.workload(key, &row.display_name, incarnation, reason)
    }
}

impl Binding {
    fn target_key(&self) -> impl Serialize + '_ {
        ("bound", &self.deployment, &self.compose)
    }

    fn matches_slot(&self, row: &Observation, observations: &[Observation]) -> bool {
        self.compose.as_ref().is_none_or(|slot| {
            row.slot.as_ref() == Some(slot)
                && observations
                    .iter()
                    .filter(|other| other.slot.as_ref() == Some(slot))
                    .count()
                    == 1
        })
    }
}

struct Source {
    instance: Instance,
    snapshot: Option<runtime::Snapshot>,
    last_snapshot: Option<Instant>,
    since: u64,
    epoch: u64,
}

impl Source {
    fn new(instance: Instance, epoch: u64) -> Self {
        Self {
            instance,
            snapshot: None,
            last_snapshot: None,
            since: 0,
            epoch,
        }
    }

    async fn refresh(mut self, cycle: u64) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let due = self
            .last_snapshot
            .is_none_or(|last| last.elapsed() >= PERIOD);
        if due
            || self.since >= now
            || runtime::changed(
                &self.instance,
                self.snapshot.as_ref(),
                self.since,
                now.saturating_sub(1),
            )
            .await
            .unwrap_or(true)
        {
            self.last_snapshot = Some(Instant::now());
            self.snapshot = runtime::snapshot(&self.instance).await.ok();
            if self.snapshot.is_none() {
                self.last_snapshot = None;
                self.epoch = cycle;
            }
        }
        self.since = now.saturating_sub(1);
        self
    }
}

#[derive(Default)]
pub(crate) struct Inventory {
    sources: BTreeMap<String, Source>,
    // Allocate fresh epochs even when an endpoint is removed and later re-added.
    cycle: u64,
}

impl Inventory {
    async fn sample(&mut self) -> io::Result<Report> {
        self.refresh(Config::read(Path::new(CONFIG))?).await?;
        self.report()
    }

    async fn refresh(&mut self, config: Config) -> io::Result<()> {
        self.cycle = self
            .cycle
            .checked_add(1)
            .ok_or_else(|| io::Error::other("inventory cycle exhausted"))?;
        let mut tasks = JoinSet::new();
        for instance in config.instances {
            let source = match self.sources.remove(&instance.id) {
                Some(old) if old.instance == instance => old,
                // Binding edits require a fresh snapshot but retain outage history.
                Some(old) if old.instance.scope() == instance.scope() => {
                    Source::new(instance, old.epoch)
                }
                _ => Source::new(instance, self.cycle),
            };
            tasks.spawn(source.refresh(self.cycle));
        }
        self.sources.clear();
        while let Some(result) = tasks.join_next().await {
            let source = result.map_err(io::Error::other)?;
            self.sources.insert(source.instance.id.clone(), source);
        }
        Ok(())
    }

    fn report(&self) -> io::Result<Report> {
        let mut report = Report::default();
        for source in self.sources.values() {
            let snapshot = source.snapshot.as_ref().map(|view| view.rows.as_slice());
            report.endpoints.insert(
                source.instance.id.clone(),
                if snapshot.is_some() {
                    "online"
                } else {
                    "offline"
                },
            );
            report
                .workloads
                .extend(source.instance.reconcile(snapshot, source.epoch)?);
        }
        report
            .workloads
            .sort_by(|a, b| a.target.id.cmp(&b.target.id));
        let stamps: BTreeMap<_, _> = self
            .sources
            .iter()
            .filter_map(|(id, source)| {
                let rows = &source.snapshot.as_ref()?.rows;
                let order: BTreeSet<_> = rows.iter().map(|row| row.stamp.as_str()).collect();
                Some((id, order))
            })
            .collect();
        report.revision = digest(&(&report.endpoints, &report.workloads, stamps))?;
        Ok(report)
    }
}

async fn inspect(watch: bool) -> io::Result<()> {
    let mut inventory = Inventory::default();
    let mut previous = String::new();
    loop {
        let report = inventory.sample().await?;
        if previous != report.revision {
            let mut out = io::stdout().lock();
            serde_json::to_writer(&mut out, &report)?;
            writeln!(out)?;
            previous = report.revision;
        }
        if !watch {
            return Ok(());
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn verify_stopped_binding(instance: &str, target: &str, container: &str) -> io::Result<()> {
    let invalid = || io::Error::from(io::ErrorKind::PermissionDenied);
    if !identifier(instance) || !full_id(target) || !full_id(container) {
        return Err(invalid());
    }
    let configured = || {
        Config::read(Path::new(CONFIG))?
            .instances
            .into_iter()
            .find(|entry| entry.id == instance)
            .ok_or_else(invalid)
    };
    let approved = configured()?;
    let snapshot = runtime::snapshot(&approved).await?;
    if !approved.verifies_stopped(target, container, &snapshot.rows)?
        || !approved.same_configuration(&configured()?)
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) enum Mode<'a> {
    Once,
    Watch,
    Stream,
    VerifyStopped {
        instance: &'a str,
        target: &'a str,
        container: &'a str,
    },
}

pub(crate) fn run(mode: Mode<'_>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "Cannot initialize inventory.")?;
    let result = match mode {
        Mode::Once => runtime.block_on(inspect(false)),
        Mode::Watch => runtime.block_on(inspect(true)),
        Mode::Stream => runtime.block_on(stream::run()),
        Mode::VerifyStopped {
            instance,
            target,
            container,
        } => runtime.block_on(verify_stopped_binding(instance, target, container)),
    };
    result.map_err(|error| {
        format!(
            "Cannot read inventory. Check {CONFIG} and the output stream ({}).",
            error.kind()
        )
    })
}

#[cfg(test)]
mod tests;
