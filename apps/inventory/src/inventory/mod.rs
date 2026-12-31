//! Standalone Linux discovery. A binding identifies a policy target, never enforcement.

use palladium_firewall_inventory::{CONFIG, digest};
pub(crate) use palladium_firewall_inventory::{
    PodmanStopped, Scope, StoppedBinding, config, endpoint,
};
#[cfg(all(
    debug_assertions,
    any(
        feature = "fixture-watcher-exchange",
        all(test, feature = "fixture-watcher-pause")
    )
))]
mod fixture_exchange;
#[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
mod fixture_pause;
mod runtime;
mod stream;
mod verify;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use tokio::task::JoinSet;

pub(crate) use crate::inventory::config::Runtime;
use crate::inventory::config::{Binding, Config, Instance, Slot};

use crate::inventory::verify::RunningBinding;

const PERIOD: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_secs(3);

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

trait Reconcile {
    fn workload(
        &self,
        key: impl Serialize,
        name: &str,
        incarnation: Option<String>,
        reason: &'static str,
    ) -> io::Result<Workload>;
    fn reconcile(&self, observed: Option<&[Observation]>, epoch: u64) -> io::Result<Vec<Workload>>;
    fn verifies_stopped(
        &self,
        target: &str,
        container: &str,
        rows: &[Observation],
    ) -> io::Result<bool>;
    fn verifies_binding(
        &self,
        target: &str,
        container: &str,
        rows: &[Observation],
        matches: impl Fn(&Observation) -> bool,
    ) -> io::Result<bool>;
    fn live(
        &self,
        key: impl Serialize,
        row: &Observation,
        epoch: u64,
        bound: bool,
    ) -> io::Result<Workload>;
}

impl Reconcile for Instance {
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
        self.verifies_binding(target, container, rows, |row| row.stopped)
    }

    fn verifies_binding(
        &self,
        target: &str,
        container: &str,
        rows: &[Observation],
        matches: impl Fn(&Observation) -> bool,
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
                .any(|row| row.id == container && matches(row) && binding.matches_slot(row, rows)))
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
        } else if row.running {
            "first_packet_unverified"
        } else if row.stopped {
            "container_stopped"
        } else {
            "repair_binding"
        };
        self.workload(key, &row.display_name, incarnation, reason)
    }
}

trait SlotMatch {
    fn matches_slot(&self, row: &Observation, observations: &[Observation]) -> bool;
}
impl SlotMatch for Binding {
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
    #[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
    pause: Option<fixture_pause::Pause>,
}

impl Inventory {
    async fn sample(&mut self) -> io::Result<Report> {
        self.refresh(Config::read(Path::new(CONFIG))?).await?;
        self.report()
    }

    async fn refresh(&mut self, config: Config) -> io::Result<()> {
        #[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
        let pause = self.pause.as_mut().map(fixture_pause::Pause::cycle);
        self.refresh_sources(
            config,
            #[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
            pause,
        )
        .await
    }

    async fn refresh_sources(
        &mut self,
        config: Config,
        #[cfg(all(feature = "fixture-watcher-pause", debug_assertions))] pause: Option<
            fixture_pause::Cycle,
        >,
    ) -> io::Result<()> {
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
            #[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
            let source = if let Some(pause) = &pause
                && pause.includes(&source.instance)
            {
                if pause.blocked() {
                    tasks.spawn(std::future::ready(Source::new(source.instance, self.cycle)));
                    continue;
                }
                if pause.changed {
                    Source::new(source.instance, self.cycle)
                } else {
                    source
                }
            } else {
                source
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

pub(crate) struct ImageRepository<'a> {
    pub(crate) scope: Scope,
    pub(crate) instance: &'a str,
    pub(crate) container: &'a str,
    pub(crate) target: Option<&'a str>,
}

pub(crate) enum Mode<'a> {
    InhibitedDocker,
    #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
    VerifyPodmanProfile,
    #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
    PreflightPodmanProfile,
    Once,
    Watch,
    Stream,
    ImageRepository(ImageRepository<'a>),
    #[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
    PauseStream(u32),
    #[cfg(all(feature = "fixture-watcher-exchange", debug_assertions))]
    PauseExchange {
        uid: u32,
        hold: bool,
    },
    #[cfg(all(feature = "fixture-watcher-exchange", debug_assertions))]
    PauseLiveExchange(u32),
    #[cfg(all(feature = "fixture-watcher-resume", debug_assertions))]
    PauseResumeExchange(u32),
    VerifyStopped(StoppedBinding<'a>),
    VerifyRunningPodman,
    DiagnosePodmanStopped(PodmanStopped<'a>),
}

pub(crate) fn run(mode: Mode<'_>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "Cannot initialize inventory.")?;
    let result = match mode {
        Mode::Once => runtime.block_on(inspect(false)),
        #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
        Mode::VerifyPodmanProfile => runtime.block_on(palladium_firewall_inventory::verify()),
        #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
        Mode::PreflightPodmanProfile => runtime.block_on(palladium_firewall_inventory::preflight()),
        Mode::InhibitedDocker => runtime.block_on(runtime::inhibited_docker::verify()),
        Mode::Watch => runtime.block_on(inspect(true)),
        Mode::Stream => runtime.block_on(stream::run(Inventory::default())),
        Mode::ImageRepository(request) => {
            runtime.block_on(runtime::image_repository::report(request))
        }
        #[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
        Mode::PauseStream(uid) => fixture_pause::Pause::installed(uid).and_then(|pause| {
            runtime.block_on(stream::run(Inventory {
                pause: Some(pause),
                ..Inventory::default()
            }))
        }),
        #[cfg(all(feature = "fixture-watcher-exchange", debug_assertions))]
        Mode::PauseExchange { uid, hold } => {
            use fixture_exchange::socket::{Exchange, run};
            runtime.block_on(run(uid, Exchange::Offline { hold }))
        }
        #[cfg(all(feature = "fixture-watcher-exchange", debug_assertions))]
        Mode::PauseLiveExchange(uid) => {
            use fixture_exchange::socket::{Exchange, run};
            runtime.block_on(run(uid, Exchange::Live))
        }
        #[cfg(all(feature = "fixture-watcher-resume", debug_assertions))]
        Mode::PauseResumeExchange(uid) => {
            use fixture_exchange::socket::{Exchange, run};
            runtime.block_on(run(uid, Exchange::Resume))
        }
        Mode::VerifyStopped(binding) => runtime.block_on(verify::stopped(&binding)),
        Mode::VerifyRunningPodman => runtime.block_on(RunningBinding::verify()),
        Mode::DiagnosePodmanStopped(binding) => runtime.block_on(binding.diagnose()),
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
