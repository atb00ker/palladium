//! The Windows Filtering Platform adapter for Palladium's firewall.

#![cfg(windows)]

mod dns;
mod events;
mod filters;
mod programs;
mod routes;
mod wfp;

use std::collections::{HashMap, HashSet};
use std::io;

use palladium_firewall::rules::{Mode, Network, Policy, Reason};

use crate::filters::{Identity, Planned};
use crate::wfp::{Engine, Lifetime};

pub use crate::dns::{DnsAnswer, DnsWatch, watch_dns};
pub use crate::events::{ConnectionEvent, ConnectionWatch, watch_connections};
pub use crate::filters::MAX_DNS_NAMES;

/// One owner of Palladium's persistent rules and the session-only DNS permits.
pub struct WindowsFirewall {
    persistent: Engine,
    transient: Option<Engine>,
    policy: Option<Policy>,
    identities: Vec<Identity>,
    rules: Vec<(Planned, u64)>,
    temporary: HashMap<Planned, u64>,
    networks: Vec<Network>,
    route_revision: u64,
}

impl WindowsFirewall {
    /// Validates the Windows filter and resolver limits even for a policy stored while off.
    pub fn validate_policy_size(policy: &Policy) -> io::Result<()> {
        filters::validate_size(policy)
    }

    pub fn new() -> io::Result<Self> {
        Ok(Self {
            persistent: Engine::open(Lifetime::Persistent)?,
            transient: None,
            policy: None,
            identities: Vec::new(),
            rules: Vec::new(),
            temporary: HashMap::new(),
            networks: Vec::new(),
            route_revision: 0,
        })
    }

    /// Applies a validated Windows policy. Applying an empty policy removes the rules.
    pub fn apply(&mut self, policy: &Policy) -> io::Result<()> {
        Self::validate_policy_size(policy)?;
        let identities = programs::resolve(policy)?;
        let networks = if policy.apps.iter().any(|app| app.mode != Mode::Allow) {
            routes::networks().unwrap_or_default()
        } else {
            Vec::new()
        };
        let planned = filters::persistent(policy, &identities);
        let replace_rules =
            !planned.iter().eq(self.rules.iter().map(|(rule, _)| rule)) || !self.is_enforcing();
        let policy_changed = self.policy.as_ref() != Some(policy) || self.identities != identities;
        let previous: HashSet<_> = self.temporary.keys().cloned().collect();
        let mut wanted = filters::routes(&networks);
        if !policy_changed {
            wanted.extend(
                previous
                    .iter()
                    .filter(|rule| rule.attribution.is_some())
                    .cloned(),
            );
        }
        if !wanted.is_empty() && !self.persistent.prepared() {
            self.persistent.transaction(Engine::prepare)?;
        }
        if let Err(error) = self.replace_temporary(wanted) {
            self.withdraw_temporary();
            return Err(error);
        }
        if replace_rules && let Err(error) = self.replace_rules(planned) {
            if let Err(restore) = self.replace_temporary(previous) {
                self.withdraw_temporary();
                return Err(io::Error::other(format!(
                    "{error}; restoring previous temporary permits failed: {restore}"
                )));
            }
            return Err(error);
        }
        if networks != self.networks {
            self.route_revision = self.route_revision.wrapping_add(1);
            self.networks = networks;
        }
        self.policy = Some(policy.clone());
        self.identities = identities;
        Ok(())
    }

    fn replace_rules(&mut self, planned: Vec<Planned>) -> io::Result<()> {
        self.rules = self.persistent.transaction(|engine| {
            engine.clear()?;
            if !planned.is_empty() {
                engine.prepare()?;
            }
            planned
                .into_iter()
                .map(|rule| {
                    let id = engine.add(&rule.filter)?;
                    Ok((rule, id))
                })
                .collect()
        })?;
        Ok(())
    }

    /// Updates the temporary filters from all DNS answers that are still live.
    pub fn refresh_dns(&mut self, answers: &[DnsAnswer]) -> io::Result<()> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        let mut wanted = filters::transient(policy, &self.identities, answers);
        let routes = filters::routes(&self.networks);
        wanted.extend(routes.iter().cloned());
        if let Err(error) = self.replace_temporary(wanted) {
            if self.replace_temporary(routes).is_err() {
                // Closing the dynamic session withdraws all grants if WFP refuses an update.
                self.withdraw_temporary();
            }
            return Err(error);
        }
        Ok(())
    }

    fn withdraw_temporary(&mut self) {
        self.transient = None;
        self.temporary.clear();
    }

    fn replace_temporary(&mut self, wanted: HashSet<Planned>) -> io::Result<()> {
        if wanted.is_empty() {
            self.withdraw_temporary();
            return Ok(());
        }
        let engine = match self.transient {
            Some(ref mut engine) => engine,
            None => self.transient.insert(Engine::open(Lifetime::Session)?),
        };
        let live: HashMap<_, _> = self
            .temporary
            .iter()
            .filter(|(rule, id)| wanted.contains(*rule) && engine.holds(**id))
            .map(|(rule, id)| (rule, *id))
            .collect();
        if wanted.len() == live.len() && live.len() == self.temporary.len() {
            return Ok(());
        }
        self.temporary = engine.transaction(|engine| {
            for (rule, id) in &self.temporary {
                if !live.contains_key(rule) {
                    engine.delete(*id)?;
                }
            }
            wanted
                .into_iter()
                .map(|rule| {
                    let id = match live.get(&rule) {
                        Some(id) => *id,
                        None => engine.add(&rule.filter)?,
                    };
                    Ok((rule, id))
                })
                .collect()
        })?;
        Ok(())
    }

    /// Whether this instance has applied a policy and its complete persistent filter set remains.
    pub fn is_enforcing(&self) -> bool {
        self.policy.is_some()
            && (self.rules.is_empty() || self.persistent.prepared())
            && self.persistent.owned_filters().is_ok_and(|ids| {
                ids.len() == self.rules.len()
                    && self
                        .rules
                        .iter()
                        .all(|(_, id)| ids.contains(id) && self.persistent.holds(*id))
            })
    }

    /// Changes when a different set of connected networks or accepted routes is applied.
    pub fn route_revision(&self) -> u64 {
        self.route_revision
    }

    /// Counts the applications identified in the current policy.
    pub fn known(&self) -> usize {
        self.identities.len()
    }

    /// Whether a persistent Palladium rule remains on the machine, including after a crash.
    pub fn has_filters(&self) -> io::Result<bool> {
        self.persistent.owned_filters().map(|ids| !ids.is_empty())
    }

    /// Resolves an event to a current app and the Palladium reason for a block, when attributable.
    pub fn connection(&self, event: &ConnectionEvent) -> Option<(&str, Option<Reason>)> {
        let rule = self
            .rules
            .iter()
            .map(|(rule, id)| (rule, *id))
            .chain(self.temporary.iter().map(|(rule, id)| (rule, *id)))
            .find(|(_, id)| *id == event.filter);
        if let Some(attribution) = rule.and_then(|(rule, _)| rule.attribution)
            && attribution.reason.is_none() == event.allowed
        {
            return Some((
                &self.policy.as_ref()?.apps.get(attribution.app)?.app,
                attribution.reason,
            ));
        }
        if event.allowed {
            let index = event.identity(&self.identities)?;
            return Some((&self.policy.as_ref()?.apps.get(index)?.app, None));
        }
        None
    }

    /// Removes only Palladium's WFP objects and any DNS trace left by a crash. Stop the service first.
    pub fn remove() -> io::Result<()> {
        Engine::open(Lifetime::Persistent)?.remove()?;
        dns::cleanup()
    }
}
