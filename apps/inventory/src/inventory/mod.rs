//! Standalone Linux discovery. A binding identifies a policy target, never enforcement.

mod config;
mod endpoint;
mod runtime;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;

use crate::inventory::config::{Config, Instance, Runtime, Slot};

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
    fn workload(
        &self,
        key: impl Serialize,
        name: &str,
        incarnation: Option<String>,
        reason: &'static str,
    ) -> io::Result<Workload> {
        let id = digest(&(
            "palladium.inventory.v1",
            self.runtime,
            &self.id,
            self.owner_uid,
            &self.socket,
            key,
        ))?;
        Ok(Workload {
            target: Target {
                kind: "container",
                id,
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
            let verified = match &binding.compose {
                None => exact,
                Some(slot) => exact.filter(|row| {
                    row.slot.as_ref() == Some(slot)
                        && rows
                            .iter()
                            .filter(|other| other.slot.as_ref() == Some(slot))
                            .count()
                            == 1
                }),
            };
            let key = ("bound", &binding.deployment, &binding.compose);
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

    fn live(
        &self,
        key: impl Serialize,
        row: &Observation,
        epoch: u64,
        bound: bool,
    ) -> io::Result<Workload> {
        let incarnation = row
            .running
            .then(|| digest(&(epoch, &row.stamp)))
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

struct Source {
    instance: Instance,
    snapshot: Option<runtime::Snapshot>,
    last_snapshot: Option<Instant>,
    since: u64,
    epoch: u64,
}

impl Source {
    fn new(instance: Instance) -> Self {
        Self {
            instance,
            snapshot: None,
            last_snapshot: None,
            since: 0,
            epoch: 0,
        }
    }

    async fn refresh(mut self) -> Self {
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
                self.epoch = self.epoch.saturating_add(1);
            }
        }
        self.since = now.saturating_sub(1);
        self
    }
}

#[derive(Default)]
pub(crate) struct Inventory {
    sources: BTreeMap<String, Source>,
}

impl Inventory {
    async fn refresh(&mut self, config: Config) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        for instance in config.instances {
            let source = self
                .sources
                .remove(&instance.id)
                .filter(|s| s.instance == instance)
                .unwrap_or_else(|| Source::new(instance));
            tasks.spawn(source.refresh());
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
        inventory.refresh(Config::read(Path::new(CONFIG))?).await?;
        let report = inventory.report()?;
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

pub(crate) fn diagnose(watch: bool) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "Cannot initialize inventory.")?;
    runtime.block_on(inspect(watch)).map_err(|error| {
        format!(
            "Cannot read inventory. Check {CONFIG} and the output stream ({}).",
            error.kind()
        )
    })
}

#[cfg(test)]
mod tests;
