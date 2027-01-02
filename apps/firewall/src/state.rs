//! The firewall's state, the same on every system: the rules and whether they are on, a remote
//! change waiting for confirmation, and Activity. An `Enforcer` makes the
//! system hold the rules.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::activity::Activity;
use crate::api::inventory::{Binding, Inventory};
use crate::control::{Changed, Damage, Request, Response, Status};
use crate::sessions::Principal;
use palladium_firewall::contract::ActivityChange;
use palladium_firewall::contract::v2::{self, ErrorCode, Target, WorkloadKind};
use palladium_firewall::image_policy::ImagePolicyDocument;
use palladium_firewall::policy::PolicyVersion;
use palladium_firewall::rules::{
    AppRule, Network, Policy, Reason, Rules, SiteError, app_key, parse_sites, same_app,
};

/// The tailnet's own addresses.
pub const TAILNET: [&str; 2] = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"];

/// The addresses that are always open: the tailnet with its accepted routes, and the local LAN.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Routes {
    pub tailnet: Vec<Network>,
    pub lan: Vec<Network>,
}

/// The shortest prefix that still is a local network, for IPv4 and IPv6. A wider one, such as
/// the `/1` a hostile network hands out, is a way to the internet.
const WIDEST_LAN: (u8, u8) = (8, 48);

pub fn local_size(network: &Network) -> bool {
    let widest = if network.is_ipv4() {
        WIDEST_LAN.0
    } else {
        WIDEST_LAN.1
    };
    network.prefix >= widest
}

/// What makes the system hold the rules.
pub trait Enforcer {
    /// Replaces everything enforced. After an error the previous rules still hold.
    fn load(&mut self, policy: &Policy, version: PolicyVersion) -> Result<(), String>;
    /// Whether the system holds the rules of this policy right now.
    fn enforcing(&self, policy: &Policy) -> bool;
    /// How many programs it has told apart.
    fn known(&self) -> usize;
}

pub struct Options {
    pub rules: PathBuf,
    pub state: PathBuf,
    /// How long a change from a remote session waits for its confirmation.
    pub confirm: Duration,
}

struct Pending {
    previous: SavedPolicy,
    deadline: Instant,
    session: Option<Trial>,
    recovering: bool,
}

struct Trial {
    owner: Principal,
    token: String,
    revision: String,
    deadline: Option<u64>,
    bindings: Vec<Binding>,
    application_change: bool,
}

impl Trial {
    fn status(&self, effective: bool) -> Value {
        json!({
            "revision": self.revision,
            "deadline": self.deadline.map(crate::cli::rfc3339_timestamp),
            "effective": effective && self.application_change,
        })
    }
}

fn api_error(code: ErrorCode, message: impl Into<String>) -> v2::Error {
    v2::Error {
        code,
        message: message.into(),
    }
}

pub struct State<E> {
    options: Options,
    rules: Rules,
    containers: BTreeMap<String, v2::Rule>,
    image_policy: ImagePolicyDocument,
    /// Off keeps the rules but enforces none.
    on: bool,
    pub policy: Policy,
    pub version: PolicyVersion,
    pending: Option<Pending>,
    /// A change made at the device dropped one that waited, so its confirmation can say so.
    dropped: bool,
    /// The rule document could not be read at the start; a saved change repairs it.
    damaged: Option<Damage>,
    api_epoch: String,
    api_device: String,
    rule_generation: u64,
    status_generation: u64,
    pub enforcer: E,
    pub activity: Activity,
    pub inventory: Inventory,
    pub cache: v2::CachePolicy,
}

pub type Shared<E> = Arc<Mutex<State<E>>>;

pub fn lock<E>(shared: &Shared<E>) -> MutexGuard<'_, State<E>> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The last good rule document, beside the current one. It holds when a power cut or a damaged
/// disk leaves the current one unreadable.
fn good_copy(path: &Path) -> PathBuf {
    path.with_extension("good")
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SavedPolicy {
    #[serde(default, skip_serializing_if = "legacy_policy")]
    version: PolicyVersion,
    rules: Rules,
    on: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    containers: BTreeMap<String, v2::Rule>,
    #[serde(default, skip_serializing_if = "ImagePolicyDocument::is_empty")]
    image_policy: ImagePolicyDocument,
}

fn legacy_policy(version: &PolicyVersion) -> bool {
    *version == PolicyVersion::V1
}

fn read_policy(path: &Path) -> Result<Option<SavedPolicy>, String> {
    let failed = |error: &dyn std::fmt::Display| format!("{}: {error}", path.display());
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(&error)),
    };
    let saved: SavedPolicy = serde_json::from_slice(&bytes).map_err(|error| failed(&error))?;
    saved.rules.validate().map_err(|error| failed(&error))?;
    if saved
        .containers
        .values()
        .any(|rule| !container_rule_supported(rule))
    {
        return Err(failed(&"unsupported saved container policy"));
    }
    Ok(Some(saved))
}

fn saved_policy(path: &Path) -> Result<(SavedPolicy, Option<Damage>), String> {
    match (read_policy(path), read_policy(&good_copy(path))) {
        (Ok(Some(saved)), _) => Ok((saved, None)),
        (_, Ok(Some(saved))) => Ok((saved, Some(Damage::Copy))),
        (Ok(None), Ok(None)) => Ok((
            SavedPolicy {
                on: true,
                ..SavedPolicy::default()
            },
            None,
        )),
        _ => Err(
            "No valid saved firewall policy. Any policy already in the kernel stays in force."
                .into(),
        ),
    }
}

fn write_rules(path: &Path, snapshot: &SavedPolicy) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(snapshot).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    write_file(path, &bytes).map_err(|error| format!("cannot save {}: {error}", path.display()))?;
    if write_file(&good_copy(path), &bytes).is_err() {
        tracing::warn!("firewall.rules.copy_failed");
    }
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent directory"))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    if fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .is_err()
    {
        tracing::warn!("firewall.rules.directory_sync_failed");
    }
    Ok(())
}

fn container_rule_supported(rule: &v2::Rule) -> bool {
    rule.mode == palladium_firewall::rules::Mode::Allow && rule.sites.is_empty()
}

fn enforced(rules: &Rules, on: bool) -> Result<Policy, String> {
    let policy = rules.validate().map_err(|error| error.to_string())?;
    if policy.apps.iter().any(|app| !app.wifi || !app.mobile) {
        return Err("Mobile and Wi-Fi network rules are only supported on Android.".into());
    }
    if on {
        return Ok(policy);
    }
    Rules::default()
        .validate()
        .map_err(|error| error.to_string())
}

fn device_id(state: &Path, fallback: &str) -> String {
    let path = state.join("device-id");
    if let Ok(saved) = fs::read_to_string(&path)
        && saved.trim().len() == 36
        && saved
            .trim()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return saved.trim().to_owned();
    }
    if let Err(error) = write_file(&path, fallback.as_bytes()) {
        tracing::warn!(%error, "firewall.device_id.unavailable");
    }
    fallback.to_owned()
}

impl<E: Enforcer> State<E> {
    /// Reads the saved rules and enforces them.
    pub fn open(options: Options, enforcer: E) -> Result<Self, String> {
        let (
            SavedPolicy {
                rules,
                on,
                containers,
                image_policy,
                version,
            },
            damaged,
        ) = saved_policy(&options.rules)?;
        let policy = enforced(&rules, on)
            .map_err(|error| format!("{}: {error}", options.rules.display()))?;
        let api_epoch = fs::read_to_string("/proc/sys/kernel/random/uuid")
            .map_err(|error| format!("Cannot create a local firewall API epoch: {error}"))?
            .trim()
            .to_owned();
        let api_device = device_id(&options.state, &api_epoch);
        let activity = Activity::open(&options.state);
        let cache = v2::CachePolicy {
            generation: api_epoch.clone(),
            ..v2::CachePolicy::default()
        };
        let mut state = Self {
            options,
            rules,
            containers,
            image_policy,
            on,
            policy,
            version,
            pending: None,
            dropped: false,
            damaged,
            api_epoch,
            api_device,
            rule_generation: 0,
            status_generation: 0,
            enforcer,
            activity,
            inventory: Inventory::default(),
            cache,
        };
        state.load()?;
        tracing::info!(apps = state.policy.apps.len(), "firewall.rules.loaded");
        Ok(state)
    }

    /// Puts the rules back when something else removed them, such as `nft flush ruleset`.
    pub fn restore(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.recovering)
        {
            let _ = self.rollback();
            return;
        }
        if !self.enforcer.enforcing(&self.policy) {
            tracing::warn!("firewall.rules.gone");
            if self.load().is_err() {
                tracing::error!("firewall.rules.restore_failed");
            }
        }
    }

    fn snapshot(&self) -> SavedPolicy {
        SavedPolicy {
            rules: self.rules.clone(),
            version: self.version,
            containers: self.containers.clone(),
            image_policy: self.image_policy.clone(),
            on: self.on,
        }
    }

    fn confirmed(&self) -> SavedPolicy {
        self.pending
            .as_ref()
            .map_or_else(|| self.snapshot(), |pending| pending.previous.clone())
    }

    fn save(&mut self) -> Result<(), String> {
        if self.damaged.is_some() {
            // Kept beside the new one, for whoever wants to read what was in it.
            let broken = self.options.rules.with_extension("broken");
            // A copy, so the current file is there until the new one takes its place.
            if let Err(error) = fs::copy(&self.options.rules, broken) {
                tracing::warn!(%error, "firewall.rules.keep_failed");
            }
        }
        write_rules(&self.options.rules, &self.snapshot())?;
        self.damaged = None;
        self.rule_generation += 1;
        self.status_generation += 1;
        Ok(())
    }

    /// Enforces the current policy.
    pub fn load(&mut self) -> Result<(), String> {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.recovering)
        {
            return Err("The firewall must restore its last confirmed policy first.".into());
        }
        self.enforcer.load(&self.policy, self.version)
    }

    fn apply(&mut self, candidate: SavedPolicy) -> Result<(), String> {
        let policy = enforced(&candidate.rules, candidate.on)?;
        if candidate
            .containers
            .values()
            .any(|rule| !container_rule_supported(rule))
        {
            return Err("This service cannot hold restrictive container rules yet.".into());
        }
        let previous = std::mem::replace(&mut self.policy, policy);
        if let Err(error) = self.enforcer.load(&self.policy, candidate.version) {
            self.policy = previous;
            return Err(error);
        }
        self.rules = candidate.rules;
        self.version = candidate.version;
        self.containers = candidate.containers;
        self.image_policy = candidate.image_policy;
        self.on = candidate.on;
        self.status_generation += 1;
        Ok(())
    }

    /// Applies a change. One made at the device is saved at once; one from a remote session is
    /// undone after the confirmation window unless confirmed.
    fn change(
        &mut self,
        candidate: SavedPolicy,
        local: bool,
        permitted: impl Fn() -> bool,
    ) -> Result<Changed, v2::Error> {
        let denied = || {
            api_error(
                ErrorCode::PermissionDenied,
                "Firewall access changed before committing this operation.",
            )
        };
        if !permitted() {
            return Err(denied());
        }
        let previous_at_start = self.snapshot();
        self.apply(candidate)
            .map_err(|message| api_error(ErrorCode::Unavailable, message))?;
        let commit = if !permitted() {
            Err(denied())
        } else if local {
            self.save()
                .map_err(|message| api_error(ErrorCode::Unavailable, message))
        } else {
            Ok(())
        };
        if let Err(error) = commit {
            if self.pending.is_none() {
                self.pending = Some(Pending {
                    previous: previous_at_start,
                    deadline: Instant::now(),
                    session: None,
                    recovering: false,
                });
            }
            return match self.rollback() {
                Ok(()) => Err(error),
                Err(restore) => Err(api_error(
                    ErrorCode::Unavailable,
                    format!(
                        "{}. Restoring the confirmed kernel policy failed: {restore}",
                        error.message
                    ),
                )),
            };
        }
        if local {
            let previous = self.pending.take().map(|pending| pending.previous);
            self.dropped |= previous.is_some();
            self.record_change(previous.as_ref().unwrap_or(&previous_at_start));
            return Ok(Changed { pending: None });
        }
        let previous = self
            .pending
            .take()
            .map_or(previous_at_start, |pending| pending.previous);
        self.dropped = false;
        self.pending = Some(Pending {
            previous,
            deadline: Instant::now() + self.options.confirm,
            session: None,
            recovering: false,
        });
        tracing::info!(
            seconds = self.options.confirm.as_secs(),
            "firewall.change.pending"
        );
        Ok(Changed {
            pending: Some(self.options.confirm.as_secs()),
        })
    }

    /// Keeps each rule on the version of its program that runs now (`Rules::followed`). A change
    /// that waits for its confirmation is left alone, because this saves.
    #[cfg(windows)]
    pub fn follow(&mut self, current: impl Fn(&str) -> Option<String>) -> Result<(), String> {
        let rules = self.rules.followed(&current);
        if self.pending.is_some() || rules == self.rules {
            return Ok(());
        }
        let mut candidate = self.snapshot();
        candidate.rules = rules;
        self.apply(candidate)?;
        self.activity.rename(current);
        self.save()
    }

    fn record_change(&self, previous: &SavedPolicy) {
        if previous.rules != self.rules
            || previous.containers != self.containers
            || previous.image_policy != self.image_policy
            || previous.version != self.version
        {
            self.activity.change(ActivityChange::Rules);
        }
        if previous.on != self.on {
            self.activity.change(if self.on {
                ActivityChange::FirewallOn
            } else {
                ActivityChange::FirewallOff
            });
        }
    }

    fn confirm(&mut self) -> Result<(), String> {
        if self.pending.is_none() {
            return Err(if self.dropped {
                "a change made at the device replaced the one that waited for confirmation".into()
            } else {
                "there is no change waiting for confirmation".into()
            });
        }
        self.save()?;
        if let Some(pending) = self.pending.take() {
            self.record_change(&pending.previous);
        }
        Ok(())
    }

    pub fn expire(&mut self) {
        if self.pending.as_ref().is_some_and(|pending| {
            pending.deadline <= Instant::now()
                || pending
                    .session
                    .as_ref()
                    .is_some_and(|trial| !Binding::current(&trial.bindings, &self.inventory))
        }) {
            let _ = self.rollback();
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture_has_pending_change(&self) -> bool {
        self.pending.is_some()
    }

    #[cfg(test)]
    pub(crate) fn fixture_trial_deadline(&self) -> Option<Instant> {
        self.pending
            .as_ref()
            .filter(|pending| !pending.recovering)
            .map(|pending| pending.deadline)
    }

    fn rollback(&mut self) -> Result<(), String> {
        let Some(mut pending) = self.pending.take() else {
            return Ok(());
        };
        if let Err(error) = self.apply(pending.previous.clone()) {
            if !pending.recovering {
                self.status_generation += 1;
            }
            pending.recovering = true;
            pending.deadline = Instant::now();
            self.pending = Some(pending);
            tracing::error!("firewall.change.rollback_failed");
            return Err(error);
        }
        self.rule_generation += 1;
        tracing::warn!("firewall.change.rolled_back");
        Ok(())
    }

    pub fn trial_session(&self) -> Option<(&str, Principal)> {
        self.pending
            .as_ref()
            .and_then(|pending| pending.session.as_ref())
            .map(|trial| (trial.token.as_str(), trial.owner))
    }

    pub fn revoke_trial(
        &mut self,
        is_valid: impl FnOnce(&str, Principal) -> bool,
    ) -> Result<(), String> {
        let Some(trial) = self
            .pending
            .as_ref()
            .and_then(|pending| pending.session.as_ref())
        else {
            return Ok(());
        };
        if !is_valid(&trial.token, trial.owner) {
            self.rollback()?;
        }
        Ok(())
    }

    pub fn api_epoch(&self) -> &str {
        &self.api_epoch
    }

    pub fn api_device(&self) -> &str {
        &self.api_device
    }

    pub fn rules_revision(&self) -> String {
        format!("{}:rules:{}", self.api_epoch, self.rule_generation)
    }

    pub fn status_revision(&self) -> String {
        self.status_stamp(self.enforcer.enforcing(&self.policy))
    }

    fn status_stamp(&self, enforcing: bool) -> String {
        format!(
            "{}:status:{}:{enforcing}",
            self.api_epoch, self.status_generation
        )
    }

    fn saved_rules(&self) -> &Rules {
        self.pending
            .as_ref()
            .map_or(&self.rules, |pending| &pending.previous.rules)
    }

    fn saved_image_policy(&self) -> &ImagePolicyDocument {
        self.pending
            .as_ref()
            .map_or(&self.image_policy, |pending| &pending.previous.image_policy)
    }

    pub fn api_status(&self) -> Value {
        let enforcing = self.enforcer.enforcing(&self.policy);
        let mut status = json!({
            "on": self.on,
            "enforcing": enforcing,
            "policy_version": self.version,
            "saved_policy_version": self.saved_version(),
            "rules_revision": self.rules_revision(),
            "status_revision": self.status_stamp(enforcing),
        });
        if let Some(damage) = self.damaged {
            status["damaged"] = json!(damage);
        }
        if let Some(pending) = &self.pending {
            status["reason"] = json!(if pending.recovering {
                "policy_recovery_failed"
            } else {
                "confirmation_pending"
            });
            if let Some(trial) = &pending.session {
                let mut trial_status = trial.status(enforcing);
                trial_status["confirmable"] = json!(
                    (enforcing || !trial.application_change)
                        && !pending.recovering
                        && Instant::now() < pending.deadline
                        && Binding::current(&trial.bindings, &self.inventory)
                );
                status["pending"] = trial_status;
            }
        }
        status
    }

    pub fn api_rules(&self, destinations: bool) -> Value {
        let enforcing = self.enforcer.enforcing(&self.policy);
        let active = self.on && enforcing;
        let saved = &self.saved_rules().apps;
        let effective = &self.rules.apps;
        let project = |saved: Option<&AppRule>, effective: Option<&AppRule>| {
            let app = saved.or(effective).expect("a rule projection has a target");
            let active_rule = effective.filter(|_| active);
            let mut record = json!({
                "target": {"kind": "application", "id": app.app},
                "saved_mode": saved.map(|rule| rule.mode),
                "effective_mode": active_rule.map(|rule| rule.mode),
                "coverage": if active_rule.is_some() { "active" } else { "inactive" },
                "pending": saved != effective,
            });
            if destinations {
                if let Some(saved) = saved {
                    record["sites"] = json!(saved.sites);
                }
                if let Some(effective) = active_rule {
                    record["effective_sites"] = json!(effective.sites);
                }
            }
            record
        };
        let mut rules: Vec<_> = if self.pending.is_none() {
            saved
                .iter()
                .map(|rule| project(Some(rule), Some(rule)))
                .collect()
        } else {
            let mut candidates: BTreeMap<_, _> = effective
                .iter()
                .map(|rule| (app_key(&rule.app), rule))
                .collect();
            let mut rules: Vec<_> = saved
                .iter()
                .map(|rule| project(Some(rule), candidates.remove(&app_key(&rule.app))))
                .collect();
            rules.extend(
                candidates
                    .into_values()
                    .map(|rule| project(None, Some(rule))),
            );
            rules
        };
        let saved_containers = self
            .pending
            .as_ref()
            .map_or(&self.containers, |pending| &pending.previous.containers);
        let container_ids: std::collections::BTreeSet<_> = saved_containers
            .keys()
            .chain(self.containers.keys())
            .collect();
        let inventory = self.inventory.snapshot();
        for id in container_ids {
            let saved = saved_containers.get(id);
            let staged = self.containers.get(id);
            let target = Target {
                kind: WorkloadKind::Container,
                id: id.clone(),
            };
            let observation = inventory
                .as_ref()
                .and_then(|view| view.rule_observation(&target));
            let live = observation.is_some_and(|(live, _)| live);
            rules.push(json!({
                "target": target,
                "saved_mode": saved.map(|rule| rule.mode),
                "effective_mode": null,
                "coverage": if live { "unsupported" } else { "offline" },
                "reason": observation.map(|(_, reason)| reason),
                "pending": saved != staged,
            }));
        }
        let mut response = json!({
            "rules": rules,
            "policy_version": self.version,
            "saved_policy_version": self.saved_version(),
            "inventory_revision": inventory.as_ref().map(|view| view.revision()),
            "rules_revision": self.rules_revision(),
            "status_revision": self.status_stamp(enforcing),
        });
        let image_rules = self.api_image_rules(destinations);
        if !image_rules.is_empty() {
            response["image_rules"] = json!(image_rules);
        }
        response
    }

    fn api_image_rules(&self, destinations: bool) -> Vec<Value> {
        let saved = self.saved_image_policy().rules();
        let staged = self.image_policy.rules();
        saved
            .keys()
            .chain(staged.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .map(|repository| {
                let current = saved.get(repository);
                let next = staged.get(repository);
                let mut row = json!({
                    "repository": repository,
                    "saved_mode": current.map(|rule| rule.mode),
                    "effective_mode": null,
                    "coverage": "unsupported",
                    "pending": current != next,
                });
                if destinations && let Some(rule) = current {
                    row["sites"] = json!(rule.sites);
                }
                row
            })
            .collect()
    }

    pub fn api_workloads(&self) -> Value {
        let saved = &self.saved_rules().apps;
        let workloads: Vec<_> = saved
            .iter()
            .map(|rule| {
                json!({
                    "target": {"kind": "application", "id": rule.app},
                    "display_name": rule.app,
                })
            })
            .collect();
        json!({
            "workloads": workloads,
            "rules_revision": self.rules_revision(),
            "status_revision": self.status_revision(),
        })
    }

    pub fn api_export(&self) -> v2::Backup {
        let saved = self.confirmed();
        let mut backup: v2::Backup = saved.rules.into();
        backup.policy.version = saved.version;
        backup.image_policy = (!saved.image_policy.is_empty()).then_some(saved.image_policy);
        backup.containers = saved
            .containers
            .into_iter()
            .map(|(id, rule)| v2::ContainerRule { id, rule })
            .collect();
        backup
    }

    pub fn api_import(
        &self,
        backup: v2::Import,
        incarnations: &BTreeMap<String, String>,
    ) -> Result<(SavedPolicy, Vec<Binding>), v2::Error> {
        let saved = self.confirmed();
        let mut containers = BTreeMap::new();
        let image_policy = match &backup {
            v2::Import::Versioned(backup) => backup.image_policy.as_ref(),
            v2::Import::Legacy(_) => None,
        };
        if image_policy.is_none() && !saved.image_policy.is_empty() {
            return Err(api_error(
                ErrorCode::InvalidRequest,
                "Include the saved image policy explicitly when replacing the backup.",
            ));
        }
        let image_policy = image_policy.cloned().unwrap_or_default();
        let (version, rules) = match backup {
            v2::Import::Legacy(backup) => {
                if saved.version != PolicyVersion::V1 {
                    return Err(api_error(
                        ErrorCode::Unsupported,
                        "Use a versioned backup to review a replacement or to return to legacy network rules.",
                    ));
                }
                let rules = backup
                    .restore()
                    .map_err(|message| api_error(ErrorCode::InvalidRequest, message))?;
                (PolicyVersion::V1, rules)
            }
            v2::Import::Versioned(backup) => {
                for container in backup.containers {
                    if !container_rule_supported(&container.rule) {
                        return Err(api_error(
                            ErrorCode::Unsupported,
                            "The backup contains restrictive container rules this service cannot enforce.",
                        ));
                    }
                    if containers.insert(container.id, container.rule).is_some() {
                        return Err(api_error(
                            ErrorCode::InvalidRequest,
                            "The backup contains more than one rule for a container.",
                        ));
                    }
                }
                (
                    backup.policy.version,
                    Rules {
                        apps: backup.policy.apps,
                    },
                )
            }
        };
        if saved
            .containers
            .keys()
            .any(|id| !containers.contains_key(id))
        {
            return Err(api_error(
                ErrorCode::InvalidRequest,
                "Remove omitted container rules explicitly before replacing the backup.",
            ));
        }
        if incarnations.len() != containers.len() {
            return Err(api_error(
                ErrorCode::StaleTarget,
                "Provide the reviewed incarnation of each container in the backup.",
            ));
        }
        let mut bindings = Vec::new();
        if !containers.is_empty() {
            let view = self.inventory.snapshot().ok_or_else(|| {
                api_error(
                    ErrorCode::Unavailable,
                    "A fresh local container inventory is unavailable.",
                )
            })?;
            for id in containers.keys() {
                let target = Target {
                    kind: WorkloadKind::Container,
                    id: id.clone(),
                };
                let incarnation = incarnations.get(id).ok_or_else(|| {
                    api_error(
                        ErrorCode::StaleTarget,
                        "One of the container incarnations is missing.",
                    )
                })?;
                bindings.push(view.bind(&target, Some(incarnation))?);
            }
        }
        enforced(&rules, saved.on).map_err(|error| api_error(ErrorCode::InvalidRequest, error))?;
        Ok((
            SavedPolicy {
                rules,
                on: saved.on,
                containers,
                image_policy,
                version,
            },
            bindings,
        ))
    }

    pub fn saved_version(&self) -> PolicyVersion {
        self.pending
            .as_ref()
            .map_or(self.version, |pending| pending.previous.version)
    }

    pub fn replacement_preview(
        &self,
        candidate: &SavedPolicy,
        resolvers: &[IpAddr],
    ) -> Result<Value, v2::Error> {
        let version = self.saved_version();
        let mut preview = json!({
            "can_activate": true,
            "policy_version": candidate.version,
            "previous_policy_version": version,
            "destination_scope": if candidate.version == PolicyVersion::V2 {
                "private_and_public"
            } else {
                "legacy_public_only"
            },
        });
        if &candidate.image_policy != self.saved_image_policy() {
            preview["image_policy_effective"] = json!(false);
        }
        if version != candidate.version {
            let validate = |rules: &Rules| {
                enforced(rules, true).map_err(|error| api_error(ErrorCode::InvalidRequest, error))
            };
            let old = validate(self.saved_rules())?;
            let new = validate(&candidate.rules)?;
            let targets: BTreeMap<_, _> = old
                .apps
                .iter()
                .chain(&new.apps)
                .map(|rule| (app_key(&rule.app), &rule.app))
                .collect();
            let project = |policy: &Policy, version, id| {
                let rule = policy.find(id).map(|(_, rule)| rule);
                let mode = rule.map_or(palladium_firewall::rules::Mode::Allow, |rule| rule.mode);
                let private = if version == PolicyVersion::V1 {
                    palladium_firewall::rules::Mode::Allow
                } else {
                    mode
                };
                let dns: Vec<_> = resolvers
                    .iter()
                    .map(|address| {
                        let allowed = version == PolicyVersion::V1
                            || rule.is_none_or(|rule| rule.block_reason(*address, None).is_none());
                        json!({"address": address, "allowed": allowed})
                    })
                    .collect();
                json!({"rule_mode": mode, "private_mode": private, "dns": dns})
            };
            let changes: Vec<_> = targets
                .into_values()
                .filter_map(|id| {
                    let before = project(&old, version, id);
                    let after = project(&new, candidate.version, id);
                    (before != after)
                        .then(|| json!({"application": id, "before": before, "after": after}))
                })
                .collect();
            preview["application_changes"] = json!(changes);
        }
        Ok(preview)
    }

    pub fn check_revision(&self, expected: &str) -> Result<(), v2::Error> {
        if self.rules_revision() == expected {
            Ok(())
        } else {
            Err(api_error(
                ErrorCode::StaleRevision,
                "The saved firewall rules changed. Refresh and review the current revision.",
            ))
        }
    }

    pub fn app_candidate(
        &self,
        target: Target,
        incarnation: Option<&str>,
        rule: Option<v2::Rule>,
    ) -> Result<SavedPolicy, v2::Error> {
        if target.kind != WorkloadKind::Application {
            return Err(api_error(
                ErrorCode::Unsupported,
                "Container enforcement is unavailable in this service.",
            ));
        }
        if incarnation.is_some() {
            return Err(api_error(
                ErrorCode::InvalidRequest,
                "Application rules do not accept a container incarnation.",
            ));
        }
        let mut candidate = self.confirmed();
        let existing = candidate
            .rules
            .apps
            .iter()
            .position(|existing| same_app(&existing.app, &target.id));
        match (existing, rule) {
            (Some(index), Some(rule)) => {
                candidate.rules.apps[index].mode = rule.mode;
                candidate.rules.apps[index].sites = rule.sites;
            }
            (None, Some(rule)) => candidate.rules.apps.push(AppRule {
                app: target.id,
                mode: rule.mode,
                sites: rule.sites,
                networks: None,
                skip_exit: false,
            }),
            (Some(index), None) => {
                candidate.rules.apps.remove(index);
            }
            (None, None) => {
                return Err(api_error(
                    ErrorCode::StaleTarget,
                    "The application has no saved firewall rule.",
                ));
            }
        }
        enforced(&candidate.rules, candidate.on)
            .map_err(|error| api_error(ErrorCode::InvalidRequest, error))?;
        Ok(candidate)
    }

    pub fn container_candidate(
        &self,
        id: String,
        rule: Option<v2::Rule>,
    ) -> Result<SavedPolicy, v2::Error> {
        let mut candidate = self.confirmed();
        if let Some(rule) = rule {
            parse_sites(rule.mode, &rule.sites).map_err(|error| {
                let message = match error {
                    SiteError::Required => "This container rule requires at least one site.",
                    SiteError::Unused => "Allow Everything and Block Everything cannot list sites.",
                    SiteError::Invalid(_) => "Use a domain name, IP address or CIDR for each site.",
                };
                api_error(ErrorCode::InvalidRequest, message)
            })?;
            if !container_rule_supported(&rule) {
                return Err(api_error(
                    ErrorCode::Unsupported,
                    "First-packet enforcement for restrictive container rules is unverified.",
                ));
            }
            candidate.containers.insert(id, rule);
        } else if candidate.containers.remove(&id).is_none() {
            return Err(api_error(
                ErrorCode::StaleTarget,
                "The container has no saved firewall rule.",
            ));
        }
        Ok(candidate)
    }

    pub fn api_container_change(
        &mut self,
        candidate: SavedPolicy,
        bindings: Vec<Binding>,
        token: &str,
        owner: Principal,
        local: bool,
        permitted: impl Fn() -> bool,
    ) -> Result<Value, v2::Error> {
        let inventory = self.inventory.clone();
        let application_change = candidate.on != self.on
            || candidate.rules != self.rules
            || candidate.version != self.version;
        let local = local && candidate.image_policy == self.image_policy;
        let mut result = self.api_change(Some(candidate), None, token, owner, local, || {
            permitted() && Binding::current(&bindings, &inventory)
        })?;
        if let Some(trial) = self
            .pending
            .as_mut()
            .and_then(|pending| pending.session.as_mut())
        {
            trial.bindings = bindings;
            trial.application_change = application_change;
            if !application_change {
                result["pending"]["effective"] = json!(false);
            }
        }
        Ok(result)
    }

    pub fn api_change(
        &mut self,
        candidate: Option<SavedPolicy>,
        enabled: Option<bool>,
        token: &str,
        owner: Principal,
        local: bool,
        permitted: impl Fn() -> bool,
    ) -> Result<Value, v2::Error> {
        if self.pending.is_some() {
            return Err(api_error(
                ErrorCode::ChangePending,
                "A firewall change is already waiting for confirmation.",
            ));
        }
        let mut candidate = candidate.unwrap_or_else(|| self.snapshot());
        candidate.on = enabled.unwrap_or(candidate.on);
        let immediate = local && candidate.version == self.version;
        self.change(candidate, immediate, permitted)?;
        let enforcing = self.enforcer.enforcing(&self.policy);
        let revision = self.status_stamp(enforcing);
        let mut response = json!({
            "rules_revision": self.rules_revision(),
            "status_revision": revision,
        });
        if let Some(pending) = &mut self.pending {
            let trial = Trial {
                owner,
                token: token.to_owned(),
                revision,
                deadline: SystemTime::now()
                    .checked_add(pending.deadline.saturating_duration_since(Instant::now()))
                    .and_then(|deadline| deadline.duration_since(UNIX_EPOCH).ok())
                    .map(|time| time.as_secs()),
                bindings: Vec::new(),
                application_change: true,
            };
            response["pending"] = trial.status(enforcing);
            pending.session = Some(trial);
        }
        Ok(response)
    }

    pub fn api_finish(
        &mut self,
        expected: &str,
        token: &str,
        owner: Principal,
        confirm: bool,
        local_recovery: bool,
        permitted: impl Fn() -> bool,
    ) -> Result<Value, v2::Error> {
        let Some(pending) = &self.pending else {
            return Err(api_error(
                ErrorCode::ConfirmationExpired,
                "There is no versioned change waiting for confirmation.",
            ));
        };
        let Some(trial) = &pending.session else {
            return Err(api_error(
                ErrorCode::PermissionDenied,
                "This request cannot resolve an unversioned change.",
            ));
        };
        let matches_session = trial.owner == owner && trial.token == token;
        if !(matches_session || (!confirm && local_recovery)) {
            return Err(api_error(
                ErrorCode::PermissionDenied,
                "This session cannot resolve the pending change.",
            ));
        }
        if trial.revision != expected {
            return Err(api_error(
                ErrorCode::StaleRevision,
                "The pending firewall revision changed.",
            ));
        }
        if confirm && trial.application_change && !self.enforcer.enforcing(&self.policy) {
            return Err(api_error(
                ErrorCode::Unavailable,
                "The pending firewall policy is no longer enforced.",
            ));
        }
        if !permitted() {
            return Err(api_error(
                ErrorCode::PermissionDenied,
                "Firewall access changed before resolving this operation.",
            ));
        }
        if confirm && !Binding::current(&trial.bindings, &self.inventory) {
            return Err(api_error(
                ErrorCode::StaleTarget,
                "The pending container identity or availability changed.",
            ));
        }
        if confirm && Instant::now() >= pending.deadline {
            return Err(api_error(
                ErrorCode::ConfirmationExpired,
                "The firewall confirmation window expired.",
            ));
        }
        if confirm {
            self.confirm()
        } else {
            self.rollback()
        }
        .map_err(|error| api_error(ErrorCode::Unavailable, error))?;
        Ok(json!({
            "rules_revision": self.rules_revision(),
            "status_revision": self.status_revision(),
        }))
    }

    pub fn handle(&mut self, request: Request, local: bool) -> Response {
        self.expire();
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.recovering || pending.session.is_some())
            && !matches!(request, Request::Status | Request::Rules)
        {
            return Response::failure(
                "A versioned firewall change is waiting for its own session.",
            );
        }
        let changed = |state: &mut Self, candidate| match state.change(candidate, local, || true) {
            Ok(changed) => Response::success(changed),
            Err(error) => Response::failure(error.message),
        };
        let mut candidate = if local {
            self.confirmed()
        } else {
            self.snapshot()
        };
        match request {
            Request::Status => Response::success(Status {
                on: self.on,
                enforcing: self.enforcer.enforcing(&self.policy),
                damaged: self.damaged,
                apps: self.rules.apps.len(),
                cgroups: self.enforcer.known(),
                pending: self.pending.as_ref().map(|pending| {
                    pending
                        .deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                }),
            }),
            Request::Rules => {
                let stable = self
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.recovering || pending.session.is_some());
                Response::success(if stable {
                    self.saved_rules()
                } else {
                    &self.rules
                })
            }
            Request::Replace { rules } => {
                if candidate.version != PolicyVersion::V1
                    || !candidate.containers.is_empty()
                    || !candidate.image_policy.is_empty()
                {
                    return Response::failure(
                        "Use the versioned API to review saved network semantics and container rules before replacement.",
                    );
                }
                candidate.rules = rules;
                changed(self, candidate)
            }
            Request::Switch { on } => {
                candidate.on = on;
                changed(self, candidate)
            }
            Request::Put { rule } => {
                match candidate
                    .rules
                    .apps
                    .iter_mut()
                    .find(|existing| same_app(&existing.app, &rule.app))
                {
                    Some(existing) => *existing = rule,
                    None => candidate.rules.apps.push(rule),
                }
                changed(self, candidate)
            }
            Request::Remove { app } => {
                let before = candidate.rules.apps.len();
                candidate
                    .rules
                    .apps
                    .retain(|rule| !same_app(&rule.app, &app));
                if candidate.rules.apps.len() == before {
                    return Response::failure(format!("{app} has no rule"));
                }
                changed(self, candidate)
            }
            Request::Confirm
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.deadline <= Instant::now()) =>
            {
                Response::failure(
                    "The confirmation window expired. Restoring the previous firewall policy.",
                )
            }
            Request::Confirm => match self.confirm() {
                Ok(()) => Response::success(Changed { pending: None }),
                Err(error) => Response::failure(error),
            },
            Request::Activity { .. } | Request::SetActivity { .. } | Request::ClearActivity => {
                Response::failure("Activity requests are handled by the storage worker.")
            }
        }
    }

    /// Notes a blocked attempt of the app at `index` in the policy.
    pub fn blocked(
        &self,
        index: usize,
        destination: IpAddr,
        domain: Option<String>,
        reason: Reason,
    ) {
        if let Some(app) = self.policy.apps.get(index) {
            self.activity
                .connection(&app.app, destination, domain, Some(reason));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[derive(Default)]
    pub(crate) struct Kernel {
        loaded: Option<usize>,
        pub(crate) reject_apps: Option<usize>,
    }

    impl Enforcer for Kernel {
        fn load(&mut self, policy: &Policy, _version: PolicyVersion) -> Result<(), String> {
            if self.reject_apps == Some(policy.apps.len()) {
                return Err("mock firewall could not restore rules".into());
            }
            self.loaded = Some(policy.apps.len());
            Ok(())
        }
        fn enforcing(&self, policy: &Policy) -> bool {
            self.loaded == Some(policy.apps.len())
        }
        fn known(&self) -> usize {
            0
        }
    }

    fn options(directory: &Path) -> Options {
        Options {
            rules: directory.join("firewall.json"),
            state: directory.into(),
            confirm: Duration::from_secs(60),
        }
    }

    pub(crate) fn open(directory: &Path) -> State<Kernel> {
        State::open(options(directory), Kernel::default()).expect("starts")
    }

    fn status(state: &mut State<Kernel>) -> Status {
        let response = state.handle(Request::Status, true);
        serde_json::from_value(response.result.expect("data")).expect("a status")
    }

    fn block(state: &mut State<Kernel>, app: &str) {
        let rule = serde_json::from_value(serde_json::json!({"app": app, "mode": "block"}))
            .expect("a rule");
        assert_eq!(state.handle(Request::Put { rule }, true).error, None);
    }

    fn directory(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("palladium-state-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("a directory");
        path
    }

    pub(crate) fn flush_test_activity(state: &State<Kernel>) {
        // A List request can wake the worker just after it checked the event queue. The next
        // List runs after another pass, so the test's queued events cannot write during cleanup.
        for _ in 0..2 {
            state.activity.list(Default::default()).expect("activity");
        }
    }

    fn remove_directory(state: State<Kernel>, directory: PathBuf) {
        flush_test_activity(&state);
        drop(state);
        fs::remove_dir_all(directory).expect("removed");
    }

    #[test]
    fn rules_backup_preserves_confirmed_document_and_refuses_unsupported_intent() {
        let directory = directory("versioned-backup");
        let mut state = open(&directory);
        block(&mut state, "one");
        let original = state.saved_rules().clone();
        let exported = serde_json::to_value(state.api_export()).unwrap();
        assert_eq!(exported["version"], 2);
        assert!(exported.get("activity").is_none());
        assert!(exported.get("on").is_none());
        assert_eq!(
            state
                .api_import(
                    serde_json::from_value(exported.clone()).unwrap(),
                    &BTreeMap::new()
                )
                .unwrap()
                .0
                .rules,
            original
        );
        assert_eq!(
            state
                .api_import(
                    v2::Import::Legacy(palladium_firewall::contract::RuleBackup {
                        version: 1,
                        rules: original.clone(),
                    }),
                    &BTreeMap::new()
                )
                .unwrap()
                .0
                .rules,
            original
        );
        let mut containers = exported;
        containers["containers"] = json!([{"id":"c1","rule":{"mode":"block"}}]);
        assert_eq!(
            state
                .api_import(
                    serde_json::from_value(containers).unwrap(),
                    &BTreeMap::new()
                )
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );
        assert_eq!(state.saved_rules(), &original);
        remove_directory(state, directory);
    }

    #[test]
    fn version_change_requires_confirmation_and_preserves_backup_semantics() {
        let directory = directory("destination-migration");
        let mut state = open(&directory);
        block(&mut state, "one");
        assert_eq!(state.saved_version(), PolicyVersion::V1);
        let mut backup = state.api_export();
        assert_eq!(backup.policy.version, PolicyVersion::V1);
        backup.policy.version = PolicyVersion::V2;

        let owner = Principal {
            uid: 0,
            grant_generation: None,
        };
        let apply = |state: &mut State<Kernel>| {
            let (candidate, bindings) = state
                .api_import(v2::Import::Versioned(backup.clone()), &BTreeMap::new())
                .unwrap();
            assert_eq!(
                state.replacement_preview(&candidate, &[]).unwrap()["destination_scope"],
                "private_and_public"
            );
            state
                .api_container_change(candidate, bindings, "owner", owner, true, || true)
                .unwrap()
        };
        let trial = apply(&mut state);
        assert!(trial["pending"]["effective"].as_bool().unwrap());
        assert_eq!(state.api_status()["policy_version"], 2);
        assert_eq!(state.api_status()["saved_policy_version"], 1);
        assert_eq!(state.api_export().policy.version, PolicyVersion::V1);
        flush_test_activity(&state);
        drop(state);

        let mut state = open(&directory);
        assert_eq!(state.version, PolicyVersion::V1);
        let trial = apply(&mut state);
        let revision = trial["pending"]["revision"].as_str().unwrap();
        state
            .api_finish(revision, "owner", owner, true, false, || true)
            .unwrap();
        assert_eq!(state.api_export().policy.version, PolicyVersion::V2);
        assert!(
            !state
                .handle(
                    Request::Replace {
                        rules: Rules::default()
                    },
                    true
                )
                .ok
        );
        flush_test_activity(&state);
        drop(state);
        let restarted = open(&directory);
        assert_eq!(restarted.version, PolicyVersion::V2);
        remove_directory(restarted, directory);
    }

    #[test]
    fn bound_container_rules_survive_backup_and_legacy_application_edits() {
        let directory = directory("versioned-container");
        let mut state = open(&directory);
        let id = "c".repeat(64);
        let binding = state.inventory.seed_container("watcher", &id);
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let allowed = v2::Rule {
            mode: palladium_firewall::rules::Mode::Allow,
            sites: vec![],
        };
        let candidate = state
            .container_candidate(id.clone(), Some(allowed.clone()))
            .unwrap();
        let trial = state
            .api_container_change(
                candidate,
                vec![binding.clone()],
                "owner",
                owner,
                false,
                || true,
            )
            .unwrap();
        assert_eq!(trial["pending"]["effective"], false);
        assert_eq!(state.api_status()["pending"]["effective"], false);
        assert_eq!(state.api_status()["pending"]["confirmable"], true);
        let pending = trial["pending"]["revision"].as_str().unwrap();
        assert!(state.api_export().containers.is_empty());
        state
            .api_finish(pending, "owner", owner, true, false, || true)
            .unwrap();
        assert_eq!(state.api_export().containers[0].rule, allowed);
        block(&mut state, "test.legacy");
        assert!(
            !state
                .handle(
                    Request::Replace {
                        rules: Rules::default()
                    },
                    true
                )
                .ok
        );
        assert!(
            state
                .rules
                .apps
                .iter()
                .any(|rule| rule.app == "test.legacy")
        );
        assert_eq!(state.api_rules(true)["rules"].as_array().unwrap().len(), 2);

        let backup = v2::Import::Versioned(state.api_export());
        let refs = BTreeMap::from([(id.clone(), binding.incarnation.unwrap())]);
        assert!(state.api_import(backup.clone(), &refs).is_ok());
        state.inventory.seed_container("replacement", &id);
        assert_eq!(
            state.api_import(backup, &refs).unwrap_err().code,
            ErrorCode::StaleTarget
        );

        flush_test_activity(&state);
        drop(state);
        let restarted = open(&directory);
        assert_eq!(restarted.api_export().containers[0].rule, allowed);
        assert_eq!(
            restarted.api_rules(true)["rules"][1]["effective_mode"],
            Value::Null
        );
        assert_eq!(restarted.api_rules(true)["rules"][1]["reason"], Value::Null);
        remove_directory(restarted, directory);
    }

    #[test]
    fn container_site_errors() {
        use crate::api::{Caller, serve};
        use crate::sessions::Sessions;
        use palladium_firewall::contract::v2::Grant;

        let directory = directory("container-site-errors");
        let mut state = open(&directory);
        let id = "c".repeat(64);
        let binding = state.inventory.seed_container("current", &id);
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let mut sessions = Sessions::default();
        let token = sessions
            .open(owner, 1, Instant::now(), None, false)
            .unwrap();
        let snapshot = |state: &State<Kernel>| {
            flush_test_activity(state);
            (
                state.api_status(),
                state.api_rules(true),
                state.api_export(),
                state.activity.journal_revision(),
            )
        };
        let before = snapshot(&state);
        let revision = state.rules_revision();
        let mut call = |input: Value, grant| {
            let caller = Caller {
                scopes: &[grant].into(),
                generation: 1,
                owner,
                local: false,
                reauthorize: &|| true,
            };
            serve(
                &mut state,
                caller,
                &mut sessions,
                serde_json::from_value(input).unwrap(),
            )
            .into_result()
        };
        for op in ["validate", "apply"] {
            let mut input = json!({
                "version": 2, "op": op, "session": token, "target": binding.target,
                "expected_revision": revision, "expected_incarnation": binding.incarnation,
                "rule": {"mode": "limit", "sites": ["private.test/path"]}
            });
            let denied = call(input.clone(), Grant::PolicyRead).unwrap_err();
            assert_eq!(denied.code, ErrorCode::PermissionDenied);
            for (field, code) in [
                ("expected_revision", ErrorCode::StaleRevision),
                ("expected_incarnation", ErrorCode::StaleTarget),
            ] {
                let mut stale = input.clone();
                stale[field] = json!("previous");
                assert_eq!(call(stale, Grant::PolicyManage).unwrap_err().code, code);
            }
            for rule in [
                json!({"mode": "allow", "sites": ["private.test"]}),
                json!({"mode": "block", "sites": ["10.0.0.0/8"]}),
                json!({"mode": "limit"}),
                json!({"mode": "except", "sites": []}),
                json!({"mode": "limit", "sites": ["10.0.0.1", "private.test/path"]}),
                json!({"mode": "except", "sites": ["private.test", "2001:db8::/129"]}),
            ] {
                input["rule"] = rule;
                let failure = call(input.clone(), Grant::PolicyManage).unwrap_err();
                assert_eq!(failure.code, ErrorCode::InvalidRequest);
                for site in input["rule"]["sites"].as_array().into_iter().flatten() {
                    assert!(!failure.message.contains(site.as_str().unwrap()));
                }
            }
            for mode in ["limit", "except"] {
                input["rule"] = json!({
                    "mode": mode, "sites": ["Example.Test.", "10.0.0.1", "2001:db8::/56"]
                });
                let result = call(input.clone(), Grant::PolicyManage);
                if op == "validate" {
                    assert_eq!(
                        result.unwrap(),
                        json!({
                            "can_activate": false, "reason": "first_packet_unverified"
                        })
                    );
                } else {
                    assert_eq!(result.unwrap_err().code, ErrorCode::Unsupported);
                }
            }
        }
        assert_eq!(snapshot(&state), before);
        assert!(state.pending.is_none());
        remove_directory(state, directory);
    }

    #[test]
    fn confirmed_container_intents_fold_into_generic_activity() {
        use crate::api::history::{Access, History};
        use crate::api::{Caller, serve};
        use crate::sessions::Sessions;
        use palladium_firewall::contract::v2::Grant;

        let directory = directory("container-activity");
        let mut state = open(&directory);
        let id = "c".repeat(64);
        let target = json!({"kind": "container", "id": id});
        let incarnation = state.inventory.seed_container("original", &id).incarnation;
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let mut sessions = Sessions::default();
        let admin = sessions
            .open(owner, 1, Instant::now(), None, false)
            .unwrap();
        let reader = sessions
            .open(
                owner,
                1,
                Instant::now(),
                Some([Grant::PolicyRead, Grant::ActivityRead].into()),
                false,
            )
            .unwrap();
        let grants = [
            Grant::PolicyRead,
            Grant::PolicyManage,
            Grant::ActivityRead,
            Grant::DestinationsRead,
        ]
        .into();
        let mut request = |state: &mut State<Kernel>, token: &str, mut input: Value| {
            let scopes = sessions
                .effective(token, owner, Instant::now(), &grants)
                .unwrap();
            input["version"] = json!(2);
            input["session"] = json!(token);
            let caller = Caller {
                scopes: &scopes,
                generation: 1,
                owner,
                local: false,
                reauthorize: &|| true,
            };
            serve(
                state,
                caller,
                &mut sessions,
                serde_json::from_value(input).unwrap(),
            )
            .into_result()
        };
        let export = json!({"op": "export"});
        assert_eq!(
            request(&mut state, &reader, export.clone())
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        let mut call = |state: &mut State<Kernel>, input| request(state, &admin, input);
        let empty = call(&mut state, export.clone()).unwrap();

        let access = |session, destinations| Access {
            owner,
            session,
            filter: Default::default(),
            destinations,
        };
        let mut history = History::default();
        let page = history
            .read(
                &state.activity,
                state.api_epoch(),
                access(&reader, false),
                None,
                None,
            )
            .unwrap()
            .result;
        assert_eq!(page["entries"], json!([]));
        let cursor = page["changes_cursor"].as_str().unwrap();
        let delta = |history: &mut History, state: &State<Kernel>, cursor: &str| {
            flush_test_activity(state);
            history
                .read_changes(
                    &state.activity,
                    state.api_epoch(),
                    &access(&reader, false),
                    cursor,
                    None,
                )
                .unwrap()
                .result
        };
        let unchanged = |delta: Value, cursor: &str| {
            assert_eq!(delta["changes_cursor"], cursor);
            assert_eq!(delta["upserts"], json!([]));
            assert_eq!(delta["deleted"], json!([]));
        };
        let pending = |trial: Value| {
            assert_eq!(trial["pending"]["effective"], false);
            json!({"op": "confirm", "pending_revision": trial["pending"]["revision"].as_str().unwrap()})
        };

        let mut edit = json!({
            "op": "validate", "target": target, "expected_revision": state.rules_revision(),
            "expected_incarnation": incarnation, "rule": {"mode": "block", "sites": []}
        });
        assert_eq!(
            call(&mut state, edit.clone()).unwrap(),
            json!({"can_activate": false, "reason": "first_packet_unverified"})
        );
        edit["op"] = json!("apply");
        assert_eq!(
            call(&mut state, edit.clone()).unwrap_err().code,
            ErrorCode::Unsupported
        );
        edit["rule"]["mode"] = json!("allow");
        let confirm = pending(call(&mut state, edit).unwrap());
        unchanged(delta(&mut history, &state, cursor), cursor);
        assert_eq!(call(&mut state, export.clone()).unwrap(), empty);
        call(&mut state, confirm).unwrap();

        let added = delta(&mut history, &state, cursor);
        let row = &added["upserts"][0];
        let event_id = row["id"].as_str().unwrap();
        let change = |row: &Value, count| {
            json!({
                "id": event_id, "kind": "change", "change": "rules", "count": count,
                "first": row["first"].as_u64().unwrap(), "last": row["last"].as_u64().unwrap(),
            })
        };
        assert_eq!(added["upserts"], json!([change(row, 1)]));
        assert_eq!(added["deleted"], json!([]));
        let full = history
            .read(
                &state.activity,
                state.api_epoch(),
                access(&admin, true),
                None,
                None,
            )
            .unwrap()
            .result;
        assert_eq!(full["entries"], added["upserts"]);
        let mut saved: v2::Backup = serde_json::from_value(empty.clone()).unwrap();
        saved.containers.push(v2::ContainerRule {
            id: id.clone(),
            rule: v2::Rule {
                mode: palladium_firewall::rules::Mode::Allow,
                sites: vec![],
            },
        });
        let saved = serde_json::to_value(saved).unwrap();
        assert_eq!(call(&mut state, export.clone()).unwrap(), saved);

        let cursor = added["changes_cursor"].as_str().unwrap();
        let remove = |state: &State<Kernel>, incarnation: Option<String>| {
            json!({
                "op": "remove", "target": target, "expected_revision": state.rules_revision(),
                "expected_incarnation": incarnation,
            })
        };
        let removal = remove(&state, incarnation);
        let confirm = pending(call(&mut state, removal).unwrap());
        let fresh = state
            .inventory
            .seed_container("replacement", &id)
            .incarnation;
        assert_eq!(
            call(&mut state, confirm).unwrap_err().code,
            ErrorCode::ConfirmationExpired
        );
        unchanged(delta(&mut history, &state, cursor), cursor);
        assert_eq!(call(&mut state, export.clone()).unwrap(), saved);

        let removal = remove(&state, fresh);
        let confirm = pending(call(&mut state, removal).unwrap());
        call(&mut state, confirm).unwrap();
        let folded = delta(&mut history, &state, cursor);
        assert_ne!(folded["changes_cursor"], cursor);
        assert_eq!(folded["upserts"], json!([change(&folded["upserts"][0], 2)]));
        assert_eq!(folded["deleted"], json!([]));
        assert_eq!(call(&mut state, export).unwrap(), empty);
        remove_directory(state, directory);
    }

    #[test]
    fn a_replaced_inventory_session_rolls_back_pending_container_intent() {
        let directory = directory("versioned-container-expiry");
        let mut state = open(&directory);
        let id = "c".repeat(64);
        let binding = state.inventory.seed_container("watcher", &id);
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let allowed = v2::Rule {
            mode: palladium_firewall::rules::Mode::Allow,
            sites: vec![],
        };
        let candidate = state
            .container_candidate(id.clone(), Some(allowed))
            .unwrap();
        state
            .api_container_change(candidate, vec![binding], "owner", owner, false, || true)
            .unwrap();
        state.inventory.seed_container("replacement", &id);
        state.expire();
        assert!(state.pending.is_none());
        assert!(state.api_export().containers.is_empty());
        assert!(state.containers.is_empty());
        remove_directory(state, directory);
    }

    #[test]
    fn pending_stopped_removal_cannot_survive_same_stream_outage() {
        let directory = directory("versioned-stopped-outage");
        let mut state = open(&directory);
        let id = "c".repeat(64);
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let inventory = state.inventory.clone();
        let publish = inventory.test_stream("watcher");
        let target = Target {
            kind: WorkloadKind::Container,
            id: id.clone(),
        };
        let frame = |sequence, endpoint, reason, revision: &str| {
            json!({
                "version": 1, "sequence": sequence, "kind": "snapshot",
                "report": {
                    "revision": revision.repeat(64), "endpoints": {"engine": endpoint},
                    "workloads": [{
                        "target": target, "instance": "engine", "runtime": "podman", "owner_uid": 1201,
                        "display_name": "Worker", "incarnation": null, "coverage": "offline", "reason": reason
                    }]
                }
            })
        };
        let mut initial = frame(1, "online", "first_packet_unverified", "d");
        let row = &mut initial["report"]["workloads"][0];
        row["incarnation"] = json!("e".repeat(64));
        row["coverage"] = json!("unsupported");
        publish(initial);
        let view = inventory.snapshot().unwrap();
        let row = view.workloads().next().unwrap();
        let live = view.bind(&target, row["incarnation"].as_str()).unwrap();
        let allowed = v2::Rule {
            mode: palladium_firewall::rules::Mode::Allow,
            sites: vec![],
        };
        let candidate = state
            .container_candidate(id.clone(), Some(allowed))
            .unwrap();
        state
            .api_container_change(candidate, vec![live], "owner", owner, true, || true)
            .unwrap();

        let rule = &state.api_rules(false)["rules"][0];
        assert_eq!(rule["coverage"], "unsupported");
        assert_eq!(rule["reason"], "first_packet_unverified");
        assert_eq!(rule["effective_mode"], Value::Null);
        assert!(rule.get("sites").is_none());

        publish(frame(2, "online", "container_stopped", "a"));
        let rule = &state.api_rules(false)["rules"][0];
        assert_eq!(rule["coverage"], "offline");
        assert_eq!(rule["reason"], "container_stopped");
        let binding = inventory.snapshot().unwrap().bind(&target, None).unwrap();
        let candidate = state.container_candidate(id.clone(), None).unwrap();
        let trial = state
            .api_container_change(candidate, vec![binding], "owner", owner, false, || true)
            .unwrap();
        let revision = trial["pending"]["revision"].as_str().unwrap();
        assert_eq!(state.api_status()["pending"]["confirmable"], true);

        // A separate inventory reader can publish both frames while the
        // confirmation holds the state lock during reauthorization.
        state.expire();
        let error = state
            .api_finish(revision, "owner", owner, true, false, || {
                publish(frame(3, "offline", "runtime_offline", "b"));
                publish(frame(4, "online", "container_stopped", "a"));
                true
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StaleTarget);
        assert_eq!(state.api_status()["pending"]["confirmable"], false);
        state.expire();
        assert!(state.pending.is_none());
        assert_eq!(state.api_export().containers.len(), 1);
        assert_eq!(state.containers.len(), 1);

        let fresh = inventory.snapshot().unwrap().bind(&target, None).unwrap();
        let removal = state.container_candidate(id, None).unwrap();
        let trial = state
            .api_container_change(removal, vec![fresh], "owner", owner, false, || true)
            .unwrap();
        let revision = trial["pending"]["revision"].as_str().unwrap();
        state
            .api_finish(revision, "owner", owner, true, false, || true)
            .unwrap();
        assert!(state.api_export().containers.is_empty());
        remove_directory(state, directory);
    }

    #[test]
    fn offline_removal_rechecks_inventory_after_authorization() {
        let directory = directory("versioned-offline-container");
        let mut state = open(&directory);
        let id = "c".repeat(64);
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let binding = state.inventory.seed_container("watcher", &id);
        let allowed = v2::Rule {
            mode: palladium_firewall::rules::Mode::Allow,
            sites: vec![],
        };
        let candidate = state
            .container_candidate(id.clone(), Some(allowed))
            .unwrap();
        state
            .api_container_change(candidate, vec![binding], "owner", owner, true, || true)
            .unwrap();

        let offline = state.inventory.seed_workload("watcher", &id, false);
        assert!(offline.incarnation.is_none());
        let candidate = state.container_candidate(id.clone(), None).unwrap();
        let response = state
            .api_container_change(candidate, vec![offline], "owner", owner, false, || true)
            .unwrap();
        let pending = response["pending"]["revision"].as_str().unwrap();
        let inventory = state.inventory.clone();
        let error = state
            .api_finish(pending, "owner", owner, true, false, || {
                inventory.seed_container("watcher", &id);
                true
            })
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StaleTarget);
        assert_eq!(state.api_status()["pending"]["confirmable"], false);
        state.expire();
        assert!(state.pending.is_none());
        assert_eq!(state.api_export().containers.len(), 1);
        assert_eq!(state.containers.len(), 1);
        remove_directory(state, directory);
    }

    #[test]
    fn image_rules_require_confirmation_and_survive_restart_as_saved_only() {
        let directory = directory("stored-image-policy");
        let mut state = open(&directory);
        let owner = Principal {
            uid: 0,
            grant_generation: Some(1),
        };
        let document: ImagePolicyDocument = serde_json::from_value(json!({
            "version": 1,
            "image_rules": {
                "docker.io/atb00ker/palladium": {"mode":"limit","sites":["192.0.2.10"]}
            }
        }))
        .unwrap();
        let mut backup = state.api_export();
        backup.image_policy = Some(document.clone());
        for confirm in [false, true] {
            let (candidate, bindings) = state
                .api_import(v2::Import::Versioned(backup.clone()), &BTreeMap::new())
                .unwrap();
            assert_eq!(
                state.replacement_preview(&candidate, &[]).unwrap()["image_policy_effective"],
                false
            );
            let result = state
                .api_container_change(candidate, bindings, "session", owner, true, || true)
                .unwrap();
            assert_eq!(result["pending"]["effective"], false);
            assert!(state.api_export().image_policy.is_none());
            let revision = result["pending"]["revision"].as_str().unwrap();
            state
                .api_finish(revision, "session", owner, confirm, false, || true)
                .unwrap();
            assert_eq!(state.api_export().image_policy.is_some(), confirm);
        }
        flush_test_activity(&state);
        drop(state);
        let reopened = open(&directory);
        assert_eq!(reopened.api_export().image_policy, Some(document));
        let rules = reopened.api_rules(false);
        let image = &rules["image_rules"][0];
        assert_eq!(image["saved_mode"], "limit");
        assert_eq!(image["effective_mode"], Value::Null);
        assert_eq!(image["coverage"], "unsupported");
        assert!(image.get("sites").is_none());
        assert_eq!(
            reopened.api_rules(true)["image_rules"][0]["sites"],
            json!(["192.0.2.10"])
        );
        let mut omission = reopened.api_export();
        omission.image_policy = None;
        assert!(
            reopened
                .api_import(v2::Import::Versioned(omission), &BTreeMap::new())
                .is_err()
        );
        remove_directory(reopened, directory);
    }

    #[test]
    fn remote_only_sessions_require_trials_even_for_a_local_administrator() {
        use crate::api::{Caller, serve};
        use crate::sessions::Sessions;
        use palladium_firewall::contract::v2::Grant;

        let directory = directory("remote-only-session");
        let mut state = open(&directory);
        block(&mut state, "one");
        let owner = Principal {
            uid: 0,
            grant_generation: None,
        };
        let mut sessions = Sessions::default();
        let grants: std::collections::BTreeSet<_> = [
            Grant::StatusRead,
            Grant::PolicyRead,
            Grant::PolicyManage,
            Grant::DestinationsRead,
            Grant::ActivityManage,
        ]
        .into();
        let mut call = |state: &mut State<Kernel>, session: Option<&str>, mut input: Value| {
            let scopes = session.map_or_else(
                || grants.clone(),
                |token| {
                    sessions
                        .effective(token, owner, Instant::now(), &grants)
                        .unwrap()
                },
            );
            input["version"] = json!(2);
            if let Some(token) = session {
                input["session"] = json!(token);
            }
            serve(
                state,
                Caller {
                    scopes: &scopes,
                    generation: 1,
                    owner,
                    local: true,
                    reauthorize: &|| true,
                },
                &mut sessions,
                serde_json::from_value(input).unwrap(),
            )
            .into_result()
        };
        let open = json!({
            "op": "open_remote_session",
            "grants": ["status.read", "policy.read", "destinations.read", "policy.manage"],
        });
        let reply = call(&mut state, None, open.clone()).unwrap();
        assert_eq!(reply["remote_trials"], true);
        let token = reply["session"].as_str().unwrap();
        let other = call(&mut state, None, open).unwrap();
        let other_token = other["session"].as_str().unwrap();
        assert_eq!(
            call(
                &mut state,
                None,
                json!({"op": "open_remote_session", "grants": ["activity.manage"]}),
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidRequest,
        );
        let target = json!({"kind": "application", "id": "one"});
        let saved = fs::read(&state.options.rules).unwrap();
        let backup = state.api_export();
        for mut operation in [
            json!({"op": "apply", "target": target, "rule": {"mode": "allow", "sites": []}}),
            json!({"op": "remove", "target": target}),
            json!({"op": "replace", "backup": backup}),
            json!({"op": "switch", "on": false}),
        ] {
            operation["expected_revision"] = json!(state.rules_revision());
            let reply = call(&mut state, Some(token), operation.clone()).unwrap();
            let pending = &reply["pending"];
            assert!(pending["deadline"].is_string());
            assert_eq!(fs::read(&state.options.rules).unwrap(), saved);
            assert_eq!(
                call(
                    &mut state,
                    Some(other_token),
                    json!({"op": "rollback", "pending_revision": pending["revision"]}),
                )
                .unwrap_err()
                .code,
                ErrorCode::PermissionDenied,
            );
            assert_eq!(
                call(
                    &mut state,
                    Some(token),
                    json!({"op": "confirm", "pending_revision": "stale"}),
                )
                .unwrap_err()
                .code,
                ErrorCode::StaleRevision,
            );
            if operation["op"] == "switch" {
                assert!(!state.on);
                state.pending.as_mut().unwrap().deadline = Instant::now();
                let status = call(&mut state, Some(token), json!({"op": "status"})).unwrap();
                assert!(status.get("pending").is_none());
                assert!(state.on);
            } else {
                call(
                    &mut state,
                    Some(token),
                    json!({"op": "rollback", "pending_revision": pending["revision"]}),
                )
                .unwrap();
            }
            assert_eq!(fs::read(&state.options.rules).unwrap(), saved);
        }
        remove_directory(state, directory);
    }

    #[test]
    fn versioned_trial_requires_its_session_and_revision() {
        let directory = directory("versioned-session");
        let mut state = open(&directory);
        block(&mut state, "one");
        let old_revision = state.rules_revision();
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let response = state
            .api_change(None, Some(false), "same-session", owner, false, || true)
            .unwrap();
        let pending = response["pending"]["revision"].as_str().unwrap();
        assert_eq!(response["rules_revision"], old_revision);
        assert!(response["pending"]["deadline"].is_string());
        assert!(!state.on);
        assert!(read_policy(&state.options.rules).unwrap().unwrap().on);
        assert!(!state.handle(Request::Confirm, true).ok);
        assert!(!state.handle(Request::Switch { on: true }, true).ok);
        assert_eq!(
            state
                .api_change(None, Some(true), "other-session", owner, false, || true)
                .unwrap_err()
                .code,
            ErrorCode::ChangePending
        );
        assert_eq!(
            state
                .api_finish(pending, "other-session", owner, true, true, || true)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            state
                .api_finish("stale", "same-session", owner, true, false, || true)
                .unwrap_err()
                .code,
            ErrorCode::StaleRevision
        );
        state
            .api_finish(pending, "same-session", owner, true, false, || true)
            .unwrap();
        assert_eq!(
            state.check_revision(&old_revision).unwrap_err().code,
            ErrorCode::StaleRevision
        );
        assert!(!read_policy(&state.options.rules).unwrap().unwrap().on);
        remove_directory(state, directory);
    }

    #[test]
    fn versioned_writes_recheck_access_and_confirm_only_enforced_trials() {
        let directory = directory("versioned-recheck");
        let mut state = open(&directory);
        block(&mut state, "one");
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let checks = std::cell::Cell::new(0);
        let revoked_during_apply = || {
            checks.set(checks.get() + 1);
            checks.get() == 1
        };
        assert_eq!(
            state
                .api_change(
                    None,
                    Some(false),
                    "trial",
                    owner,
                    true,
                    revoked_during_apply
                )
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(checks.get(), 2);
        assert!(state.on);
        assert!(state.pending.is_none());
        assert!(read_policy(&state.options.rules).unwrap().unwrap().on);

        let trial = state
            .api_change(None, Some(false), "trial", owner, false, || true)
            .unwrap();
        let pending = trial["pending"]["revision"].as_str().unwrap();
        state.enforcer.loaded = None;
        assert_eq!(
            state
                .api_finish(pending, "trial", owner, true, false, || true)
                .unwrap_err()
                .code,
            ErrorCode::Unavailable
        );
        assert_eq!(state.api_status()["pending"]["effective"], false);
        state.load().unwrap();
        assert_eq!(
            state
                .api_finish(pending, "trial", owner, true, false, || false)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        assert!(read_policy(&state.options.rules).unwrap().unwrap().on);
        state
            .api_finish(pending, "trial", owner, true, false, || true)
            .unwrap();
        assert!(!read_policy(&state.options.rules).unwrap().unwrap().on);
        remove_directory(state, directory);
    }

    #[test]
    fn failed_save_and_restore_keeps_the_confirmed_snapshot_for_retry() {
        let directory = directory("versioned-save-retry");
        let mut state = open(&directory);
        block(&mut state, "one");
        let saved = directory.join("original.json");
        fs::rename(&state.options.rules, &saved).unwrap();
        fs::create_dir(&state.options.rules).unwrap();
        let owner = Principal {
            uid: 0,
            grant_generation: None,
        };
        state.enforcer.reject_apps = Some(1);
        assert_eq!(
            state
                .api_change(None, Some(false), "console", owner, true, || true)
                .unwrap_err()
                .code,
            ErrorCode::Unavailable
        );
        assert_eq!(state.api_status()["reason"], "policy_recovery_failed");
        assert_eq!(state.saved_rules().apps[0].app, "one");
        assert!(!state.on);
        assert!(!state.handle(Request::Switch { on: true }, true).ok);
        assert!(read_policy(&saved).unwrap().unwrap().on);

        state.enforcer.loaded = None;
        assert!(state.load().is_err());
        let recovering = state.status_revision();
        state.restore();
        assert_eq!(state.enforcer.loaded, None);
        assert_eq!(state.status_revision(), recovering);

        fs::remove_dir(&state.options.rules).unwrap();
        fs::rename(&saved, &state.options.rules).unwrap();
        state.enforcer.reject_apps = None;
        state.expire();
        assert!(state.on);
        assert!(state.pending.is_none());
        assert_eq!(state.rules.apps[0].app, "one");
        remove_directory(state, directory);
    }

    #[test]
    fn versioned_trial_recovers_after_revocation_expiry_and_restart() {
        let directory = directory("versioned-recovery");
        let mut state = open(&directory);
        block(&mut state, "one");
        let old_revision = state.rules_revision();
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        state
            .api_change(None, Some(false), "revoked", owner, false, || true)
            .unwrap();
        state.revoke_trial(|_, _| false).unwrap();
        assert!(state.on);
        assert_eq!(
            state.check_revision(&old_revision).unwrap_err().code,
            ErrorCode::StaleRevision
        );
        state
            .api_change(None, Some(false), "expired", owner, false, || true)
            .unwrap();
        state.pending.as_mut().unwrap().deadline = Instant::now();
        state.expire();
        assert!(state.on);
        assert!(state.pending.is_none());
        let device = state.api_device().to_owned();
        state
            .api_change(None, Some(false), "disconnected", owner, false, || true)
            .unwrap();
        flush_test_activity(&state);
        drop(state);
        let mut restarted = open(&directory);
        assert!(restarted.on);
        assert!(restarted.pending.is_none());
        assert_ne!(restarted.rules_revision(), old_revision);
        assert_eq!(restarted.api_device(), device);
        assert!(!restarted.handle(Request::Confirm, false).ok);
        remove_directory(restarted, directory);
    }

    #[test]
    fn an_empty_or_cut_file_leaves_the_last_good_rules() {
        for (name, damaged) in [("empty", ""), ("cut", "{\"apps\": [{\"app\"")] {
            let directory = directory(name);
            let mut original = open(&directory);
            block(&mut original, "one");
            flush_test_activity(&original);
            drop(original);
            fs::write(directory.join("firewall.json"), damaged).expect("damage");
            let mut state = open(&directory);
            assert_eq!(state.enforcer.loaded, Some(1));
            assert_eq!(status(&mut state).damaged, Some(Damage::Copy));
            let recovered = state.api_status();
            assert_eq!(recovered["damaged"], json!(Damage::Copy));
            assert_eq!(recovered["status_revision"], state.status_revision());
            block(&mut state, "two");
            assert_eq!(status(&mut state).damaged, None);
            let repaired = state.api_status();
            assert!(repaired.get("damaged").is_none());
            assert_ne!(recovered["status_revision"], repaired["status_revision"]);
            assert_eq!(
                fs::read_to_string(directory.join("firewall.broken")).expect("kept"),
                damaged
            );
            assert_eq!(open(&directory).enforcer.loaded, Some(2));
            remove_directory(state, directory);
        }
    }

    #[test]
    fn a_change_at_the_device_drops_one_that_waits() {
        let directory = directory("waiting");
        let mut state = open(&directory);
        let rule = |app: &str| {
            serde_json::from_value(serde_json::json!({"app": app, "mode": "block"}))
                .expect("a rule")
        };
        let remote = Request::Put { rule: rule("far") };
        assert_eq!(state.handle(remote, false).error, None);
        block(&mut state, "near");
        let error = state
            .handle(Request::Confirm, false)
            .error
            .expect("dropped");
        assert!(error.contains("made at the device"));
        assert_eq!(open(&directory).enforcer.loaded, Some(1));
        assert_eq!(state.enforcer.loaded, Some(1));
        #[cfg(unix)]
        {
            let saved = fs::metadata(directory.join("firewall.json")).expect("saved");
            assert_eq!(saved.permissions().mode() & 0o777, 0o600);
        }
        remove_directory(state, directory);
    }

    #[test]
    fn refusing_a_damaged_policy_does_not_replace_kernel_rules() {
        let directory = directory("lost");
        fs::write(directory.join("firewall.json"), "{").expect("damage");
        assert!(
            State::open(
                options(&directory),
                Kernel {
                    loaded: Some(1),
                    ..Kernel::default()
                }
            )
            .is_err()
        );
        fs::remove_dir_all(directory).expect("removed");
    }

    #[test]
    fn a_failed_save_restores_the_previous_kernel_policy() {
        let directory = directory("save");
        let mut state = open(&directory);
        block(&mut state, "one");
        let policy = directory.join("firewall.json");
        fs::remove_file(&policy).expect("remove file");
        fs::create_dir(&policy).expect("block atomic rename");
        let rule = serde_json::from_value(serde_json::json!({"app": "two", "mode": "block"}))
            .expect("rule");
        assert!(state.handle(Request::Put { rule }, true).error.is_some());
        assert_eq!(state.enforcer.loaded, Some(1));
        assert_eq!(state.rules.apps.len(), 1);
        remove_directory(state, directory);
    }

    #[test]
    fn rules_that_are_gone_are_put_back() {
        let directory = directory("gone");
        let mut state = open(&directory);
        block(&mut state, "one");
        state.enforcer.loaded = None;
        assert!(!status(&mut state).enforcing);
        state.restore();
        assert!(status(&mut state).enforcing);
        fs::remove_dir_all(directory).expect("removed");
    }
}
