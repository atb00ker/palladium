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
use crate::api::inventory::Inventory;
use crate::control::{Changed, Damage, Request, Response, Status};
use crate::sessions::Principal;
use palladium_firewall::contract::ActivityChange;
use palladium_firewall::contract::v2::{self, ErrorCode, Target, WorkloadKind};
use palladium_firewall::policy::PolicyVersion;
use palladium_firewall::rules::{AppRule, Network, Policy, Reason, Rules, app_key, same_app};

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
    fn load(&mut self, policy: &Policy) -> Result<(), String>;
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
    previous: Rules,
    previous_on: bool,
    deadline: Instant,
    session: Option<Trial>,
    recovering: bool,
}

struct Trial {
    owner: Principal,
    token: String,
    revision: String,
    deadline: Option<u64>,
}

impl Trial {
    fn status(&self, effective: bool) -> Value {
        json!({
            "revision": self.revision,
            "deadline": self.deadline.map(crate::cli::rfc3339_timestamp),
            "effective": effective,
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
    /// Off keeps the rules but enforces none.
    on: bool,
    pub policy: Policy,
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
struct SavedPolicy {
    rules: Rules,
    on: bool,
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

fn write_rules(path: &Path, rules: &Rules, on: bool) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(&SavedPolicy {
        rules: rules.clone(),
        on,
    })
    .map_err(|error| error.to_string())?;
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
        let (SavedPolicy { rules, on }, damaged) = saved_policy(&options.rules)?;
        let policy = enforced(&rules, on)
            .map_err(|error| format!("{}: {error}", options.rules.display()))?;
        let api_epoch = fs::read_to_string("/proc/sys/kernel/random/uuid")
            .map_err(|error| format!("Cannot create a local firewall API epoch: {error}"))?
            .trim()
            .to_owned();
        let api_device = device_id(&options.state, &api_epoch);
        let activity = Activity::open(&options.state);
        let mut state = Self {
            options,
            rules,
            on,
            policy,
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

    fn save(&mut self) -> Result<(), String> {
        if self.damaged.is_some() {
            // Kept beside the new one, for whoever wants to read what was in it.
            let broken = self.options.rules.with_extension("broken");
            // A copy, so the current file is there until the new one takes its place.
            if let Err(error) = fs::copy(&self.options.rules, broken) {
                tracing::warn!(%error, "firewall.rules.keep_failed");
            }
        }
        write_rules(&self.options.rules, &self.rules, self.on)?;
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
        self.enforcer.load(&self.policy)
    }

    fn apply(&mut self, rules: Rules, on: bool) -> Result<(), String> {
        let policy = enforced(&rules, on)?;
        let previous = std::mem::replace(&mut self.policy, policy);
        if let Err(error) = self.enforcer.load(&self.policy) {
            self.policy = previous;
            return Err(error);
        }
        self.rules = rules;
        self.on = on;
        self.status_generation += 1;
        Ok(())
    }

    /// Applies a change. One made at the device is saved at once; one from a remote session is
    /// undone after the confirmation window unless confirmed.
    fn change(
        &mut self,
        rules: Rules,
        on: bool,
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
        let previous_at_start = (self.rules.clone(), self.on);
        self.apply(rules, on)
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
                    previous: previous_at_start.0,
                    previous_on: previous_at_start.1,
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
            let previous = self
                .pending
                .take()
                .map(|pending| (pending.previous, pending.previous_on));
            self.dropped |= previous.is_some();
            self.record_change(previous.as_ref().unwrap_or(&previous_at_start));
            return Ok(Changed { pending: None });
        }
        let (previous, previous_on) = self.pending.take().map_or(previous_at_start, |pending| {
            (pending.previous, pending.previous_on)
        });
        self.dropped = false;
        self.pending = Some(Pending {
            previous,
            previous_on,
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
        self.apply(rules, self.on)?;
        self.activity.rename(current);
        self.save()
    }

    fn record_change(&self, previous: &(Rules, bool)) {
        if previous.0 != self.rules {
            self.activity.change(ActivityChange::Rules);
        }
        if previous.1 != self.on {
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
            self.record_change(&(pending.previous, pending.previous_on));
        }
        Ok(())
    }

    pub fn expire(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.deadline <= Instant::now())
        {
            let _ = self.rollback();
        }
    }

    fn rollback(&mut self) -> Result<(), String> {
        let Some(mut pending) = self.pending.take() else {
            return Ok(());
        };
        if let Err(error) = self.apply(pending.previous.clone(), pending.previous_on) {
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
            .map_or(&self.rules, |pending| &pending.previous)
    }

    pub fn api_status(&self) -> Value {
        let enforcing = self.enforcer.enforcing(&self.policy);
        let mut status = json!({
            "on": self.on,
            "enforcing": enforcing,
            "rules_revision": self.rules_revision(),
            "status_revision": self.status_stamp(enforcing),
        });
        if let Some(pending) = &self.pending {
            status["reason"] = json!(if pending.recovering {
                "policy_recovery_failed"
            } else {
                "confirmation_pending"
            });
            if let Some(trial) = &pending.session {
                let mut trial_status = trial.status(enforcing);
                trial_status["confirmable"] =
                    json!(enforcing && !pending.recovering && Instant::now() < pending.deadline);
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
        let rules: Vec<_> = if self.pending.is_none() {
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
        json!({
            "rules": rules,
            "rules_revision": self.rules_revision(),
            "status_revision": self.status_stamp(enforcing),
        })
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
        self.saved_rules().clone().into()
    }

    pub fn api_import(&self, backup: v2::Import) -> Result<Rules, v2::Error> {
        let rules = match backup {
            v2::Import::Legacy(backup) => backup
                .restore()
                .map_err(|message| api_error(ErrorCode::InvalidRequest, message))?,
            v2::Import::Versioned(backup) => {
                if !backup.containers.is_empty() || backup.policy.version != PolicyVersion::V1 {
                    return Err(api_error(
                        ErrorCode::Unsupported,
                        "The backup contains workloads or policy semantics unavailable in this service.",
                    ));
                }
                Rules {
                    apps: backup.policy.apps,
                }
            }
        };
        enforced(&rules, self.on).map_err(|error| api_error(ErrorCode::InvalidRequest, error))?;
        Ok(rules)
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
    ) -> Result<Rules, v2::Error> {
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
        let mut candidate = self.saved_rules().clone();
        let existing = candidate
            .apps
            .iter()
            .position(|existing| same_app(&existing.app, &target.id));
        match (existing, rule) {
            (Some(index), Some(rule)) => {
                candidate.apps[index].mode = rule.mode;
                candidate.apps[index].sites = rule.sites;
            }
            (None, Some(rule)) => candidate.apps.push(AppRule {
                app: target.id,
                mode: rule.mode,
                sites: rule.sites,
                networks: None,
                skip_exit: false,
            }),
            (Some(index), None) => {
                candidate.apps.remove(index);
            }
            (None, None) => {
                return Err(api_error(
                    ErrorCode::StaleTarget,
                    "The application has no saved firewall rule.",
                ));
            }
        }
        enforced(&candidate, self.on)
            .map_err(|error| api_error(ErrorCode::InvalidRequest, error))?;
        Ok(candidate)
    }

    pub fn api_change(
        &mut self,
        candidate: Option<Rules>,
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
        let candidate = candidate.unwrap_or_else(|| self.rules.clone());
        self.change(candidate, enabled.unwrap_or(self.on), local, permitted)?;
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
        if confirm && !self.enforcer.enforcing(&self.policy) {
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
        let changed = |state: &mut Self, rules, on| match state.change(rules, on, local, || true) {
            Ok(changed) => Response::success(changed),
            Err(error) => Response::failure(error.message),
        };
        // A change made at the device builds on what is saved, not on one that still waits.
        let (saved, saved_on) = match &self.pending {
            Some(pending) if local => (pending.previous.clone(), pending.previous_on),
            _ => (self.rules.clone(), self.on),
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
            Request::Replace { rules } => changed(self, rules, saved_on),
            Request::Switch { on } => changed(self, saved, on),
            Request::Put { rule } => {
                let mut rules = saved;
                match rules
                    .apps
                    .iter_mut()
                    .find(|existing| same_app(&existing.app, &rule.app))
                {
                    Some(existing) => *existing = rule,
                    None => rules.apps.push(rule),
                }
                changed(self, rules, saved_on)
            }
            Request::Remove { app } => {
                let mut rules = saved;
                let before = rules.apps.len();
                rules.apps.retain(|rule| !same_app(&rule.app, &app));
                if rules.apps.len() == before {
                    return Response::failure(format!("{app} has no rule"));
                }
                changed(self, rules, saved_on)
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
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[derive(Default)]
    struct Kernel {
        loaded: Option<usize>,
        reject_apps: Option<usize>,
    }

    impl Enforcer for Kernel {
        fn load(&mut self, policy: &Policy) -> Result<(), String> {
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

    fn open(directory: &Path) -> State<Kernel> {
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

    fn flush_test_activity(state: &State<Kernel>) {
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
                .api_import(serde_json::from_value(exported.clone()).unwrap())
                .unwrap(),
            original
        );
        assert_eq!(
            state
                .api_import(v2::Import::Legacy(
                    palladium_firewall::contract::RuleBackup {
                        version: 1,
                        rules: original.clone(),
                    }
                ))
                .unwrap(),
            original
        );
        let mut unified = exported.clone();
        unified["policy"]["version"] = json!(2);
        let mut containers = exported;
        containers["containers"] = json!([{"id":"c1","rule":{"mode":"block"}}]);
        for unsupported in [unified, containers] {
            assert_eq!(
                state
                    .api_import(serde_json::from_value(unsupported).unwrap())
                    .unwrap_err()
                    .code,
                ErrorCode::Unsupported
            );
        }
        assert_eq!(state.saved_rules(), &original);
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
            block(&mut state, "two");
            assert_eq!(status(&mut state).damaged, None);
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
