//! The firewall's state, the same on every system: the rules and whether they are on, a remote
//! change waiting for confirmation, what DNS answers showed, and Activity. An `Enforcer` makes the
//! system hold the rules.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::activity::Activity;
use crate::control::{Changed, Damage, Request, Response, Status};
use palladium_firewall::contract::ActivityChange;
use palladium_firewall::packet::Answer;
use palladium_firewall::rules::{Network, Policy, Reason, Rules, same_app};

/// How many resolved addresses the helper remembers.
const MAX_RESOLVED: usize = 8192;
/// Domain entries live at least this long, whatever the record's TTL.
pub const MIN_TTL: u64 = 60;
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

/// An address a listed domain resolved to, with the seconds it stays valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub address: IpAddr,
    pub domain: String,
    pub seconds: u64,
}

/// What makes the system hold the rules.
pub trait Enforcer {
    /// Replaces everything enforced. After an error the previous rules still hold.
    fn load(&mut self, policy: &Policy, resolved: &[Resolved]) -> Result<(), String>;
    /// Opens newly resolved addresses for the apps that list their names.
    fn open(&mut self, policy: &Policy, resolved: &[Resolved]) -> Result<(), String>;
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
    resolved: HashMap<(IpAddr, String), Instant>,
    pub enforcer: E,
    pub activity: Activity,
}

pub type Shared<E> = Arc<Mutex<State<E>>>;

pub fn lock<E>(shared: &Shared<E>) -> MutexGuard<'_, State<E>> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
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

impl<E: Enforcer> State<E> {
    /// Reads the saved rules and enforces them.
    pub fn open(options: Options, enforcer: E) -> Result<Self, String> {
        let (SavedPolicy { rules, on }, damaged) = saved_policy(&options.rules)?;
        let policy = enforced(&rules, on)
            .map_err(|error| format!("{}: {error}", options.rules.display()))?;
        let activity = Activity::open(&options.state);
        let mut state = Self {
            options,
            rules,
            on,
            policy,
            pending: None,
            dropped: false,
            damaged,
            resolved: HashMap::new(),
            enforcer,
            activity,
        };
        state.load()?;
        tracing::info!(apps = state.policy.apps.len(), "firewall.rules.loaded");
        Ok(state)
    }

    /// Puts the rules back when something else removed them, such as `nft flush ruleset`.
    pub fn restore(&mut self) {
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
        Ok(())
    }

    fn resolved(&self, now: Instant) -> Vec<Resolved> {
        self.resolved
            .iter()
            .filter(|(_, expires)| **expires > now)
            .map(|((address, domain), expires)| Resolved {
                address: *address,
                domain: domain.clone(),
                seconds: expires.duration_since(now).as_secs(),
            })
            .collect()
    }

    /// Enforces the current policy with what the helper learned.
    pub fn load(&mut self) -> Result<(), String> {
        let resolved = self.resolved(Instant::now());
        self.enforcer.load(&self.policy, &resolved)
    }

    fn apply(&mut self, rules: Rules, on: bool) -> Result<(), String> {
        let policy = enforced(&rules, on)?;
        let previous = std::mem::replace(&mut self.policy, policy);
        if let Err(error) = self.load() {
            self.policy = previous;
            return Err(error);
        }
        self.rules = rules;
        self.on = on;
        Ok(())
    }

    /// Applies a change. One made at the device is saved at once; one from a remote session is
    /// undone after the confirmation window unless confirmed.
    fn change(&mut self, rules: Rules, on: bool, local: bool) -> Result<Changed, String> {
        let previous_at_start = (self.rules.clone(), self.on);
        self.apply(rules, on)?;
        if local {
            if let Err(error) = self.save() {
                return match self.apply(previous_at_start.0, previous_at_start.1) {
                    Ok(()) => Err(error),
                    Err(restore) => Err(format!(
                        "{error}. Restoring the previous kernel policy also failed: {restore}"
                    )),
                };
            }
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
            let Some(pending) = self.pending.take() else {
                return;
            };
            if self
                .apply(pending.previous.clone(), pending.previous_on)
                .is_ok()
            {
                tracing::warn!("firewall.change.rolled_back");
            } else {
                self.pending = Some(pending);
                tracing::error!("firewall.change.rollback_failed");
            }
        }
    }

    pub fn handle(&mut self, request: Request, local: bool) -> Response {
        self.expire();
        let changed = |state: &mut Self, rules, on| match state.change(rules, on, local) {
            Ok(changed) => Response::success(changed),
            Err(error) => Response::failure(error),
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
            Request::Rules => Response::success(&self.rules),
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

    /// Remembers a DNS answer and opens its addresses for the apps that list the name.
    pub fn learn(&mut self, answer: Answer) {
        let now = Instant::now();
        if self.resolved.len() + answer.addresses.len() > MAX_RESOLVED {
            self.resolved.retain(|_, expires| *expires > now);
            if self.resolved.len() + answer.addresses.len() > MAX_RESOLVED {
                self.resolved.clear();
            }
        }
        let mut entries = Vec::new();
        for (address, ttl) in answer.addresses {
            let seconds = u64::from(ttl).max(MIN_TTL);
            self.resolved.insert(
                (address, answer.name.clone()),
                now + Duration::from_secs(seconds),
            );
            entries.push(Resolved {
                address,
                domain: answer.name.clone(),
                seconds,
            });
        }
        if self.enforcer.open(&self.policy, &entries).is_err() {
            tracing::warn!("firewall.dns.add_failed");
        }
    }

    /// The name an address was last known by.
    pub fn domain(&self, address: IpAddr) -> Option<String> {
        self.resolved
            .iter()
            .filter(|((known, _), expires)| *known == address && **expires > Instant::now())
            .max_by_key(|(_, expires)| **expires)
            .map(|((_, domain), _)| domain.clone())
    }

    /// Notes a blocked attempt of the app at `index` in the policy.
    pub fn blocked(&mut self, index: usize, destination: IpAddr, reason: Reason) {
        let Some(app) = self.policy.apps.get(index).map(|app| app.app.clone()) else {
            return;
        };
        let domain = self.domain(destination);
        self.activity
            .connection(&app, destination, domain, Some(reason));
    }

    pub fn forget_expired(&mut self) {
        let now = Instant::now();
        self.resolved.retain(|_, expires| *expires > now);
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
    }

    impl Enforcer for Kernel {
        fn load(&mut self, policy: &Policy, _: &[Resolved]) -> Result<(), String> {
            self.loaded = Some(policy.apps.len());
            Ok(())
        }
        fn open(&mut self, _: &Policy, _: &[Resolved]) -> Result<(), String> {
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

    #[test]
    fn an_empty_or_cut_file_leaves_the_last_good_rules() {
        for (name, damaged) in [("empty", ""), ("cut", "{\"apps\": [{\"app\"")] {
            let directory = directory(name);
            block(&mut open(&directory), "one");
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
            fs::remove_dir_all(directory).expect("removed");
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
        fs::remove_dir_all(directory).expect("removed");
    }

    #[test]
    fn refusing_a_damaged_policy_does_not_replace_kernel_rules() {
        let directory = directory("lost");
        fs::write(directory.join("firewall.json"), "{").expect("damage");
        assert!(State::open(options(&directory), Kernel { loaded: Some(1) }).is_err());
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
        fs::remove_dir_all(directory).expect("removed");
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
