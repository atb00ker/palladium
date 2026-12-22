//! A change to the rules of one installed profile.

use std::fs;

use palladium_domain::Refusal;
use palladium_domain::policy::{Policy, Source};
use palladium_domain::rule::{Rule, Transition, UNIX_SETUP, render, set_file};
use serde::{Deserialize, Serialize};

use crate::change::{check_impact, check_revision};
use crate::files::Trust;
use crate::plan::{FileChange, Plan};
use crate::{Error, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub filename: String,
    /// The revision the person reviewed.
    pub revision: String,
    pub rules: Vec<Rule>,
    /// Whether the person confirmed the new high-impact rules on their own.
    #[serde(default)]
    pub accept_high_impact: bool,
}

impl System {
    pub(crate) fn commit(&self, request: &Request) -> Result<(), Error> {
        // Both binaries exist before anything touches the disk. Loading either skips all caches.
        let (policy, plan) = self.plan_edit(request, Trust::Administrator)?;
        check_impact(&policy.rules, &request.rules, request.accept_high_impact)?;
        self.check_loaded(&policy.source.name)?;
        self.check_targets(&request.rules)?;
        if policy != self.inspect(&request.filename, Trust::Administrator)? {
            return Err(Error::refused(
                "Policy files changed during review. Refresh before retrying.",
            ));
        }
        self.run(&plan)
    }

    /// Checks and compiles a request without writing or loading it.
    pub(crate) fn plan_edit(
        &self,
        request: &Request,
        trust: Trust,
    ) -> Result<(Policy, Plan), Error> {
        let policy = self.inspect(&request.filename, trust)?;
        check_revision(&policy.revision(), &request.revision)?;
        let local = policy.updated(&request.rules)?;
        self.check_rules(&policy.source, &request.rules, trust)?;
        let candidate = policy.preview(local.as_deref());
        let names = self.names(&policy.source.text)?;
        let name = policy.source.name.clone();
        let child = format!("{name}//");
        if !names.contains(&name)
            || !names
                .iter()
                .all(|item| *item == name || item.starts_with(&child))
            || self.names(&candidate)? != names
        {
            return Err(Error::refused(
                "The parser found an unexpected profile. No changes were made.",
            ));
        }
        let path = self.profiles.join("local").join(&request.filename);
        let plan = Plan {
            undo_load: vec![(name.clone(), self.compile(&policy.source.text)?)],
            load: vec![(name, self.compile(&candidate)?)],
            files: vec![FileChange::replace(path, policy.local.clone(), local)?],
            ..Plan::default()
        };
        Ok((policy, plan))
    }

    /// Refuses rules that the kernel or the feature ABI of this profile would ignore. Only the new
    /// rules count: vendor rules may cover more than the running kernel enforces.
    pub(crate) fn check_rules(
        &self,
        source: &Source,
        rules: &[Rule],
        trust: Trust,
    ) -> Result<(), Error> {
        let mut all = Vec::new();
        for rule in rules {
            match rule {
                Rule::Set(rule) => {
                    all.extend(self.read_set(&set_file(&rule.name)?, trust)?.set.rules);
                }
                Rule::Abstraction(rule) => self.check_abstraction(&rule.name, trust)?,
                _ => {}
            }
        }
        all.extend(rules.iter().cloned());
        self.features()?.check(&all)?;
        let mut text = render(rules)?;
        if all.iter().any(|rule| matches!(rule, Rule::Dbus(_))) {
            // D-Bus mediation needs Unix socket mediation. On a kernel newer than the parser the
            // second can be missing, and the parser reports that only for Unix socket rules.
            text.push_str(UNIX_SETUP);
        }
        self.verify(&source.alone(&text))
    }

    pub(crate) fn check_loaded(&self, name: &str) -> Result<(), Error> {
        let expected = format!("{name} (enforce)");
        if !self.loaded()?.lines().any(|line| line == expected) {
            return Err(Error::refused(
                "This profile is not loaded in enforce mode. Check it with aa-status.",
            ));
        }
        Ok(())
    }

    pub(crate) fn is_loaded(&self, name: &str) -> Result<bool, Error> {
        Ok(self.loaded()?.lines().any(|line| {
            line.rsplit_once(" (")
                .is_some_and(|(loaded, _)| loaded == name)
        }))
    }

    /// A program sent to a profile that is not loaded cannot start.
    pub(crate) fn check_targets(&self, rules: &[Rule]) -> Result<(), Error> {
        for rule in rules {
            if let Rule::Execute(rule) = rule
                && rule.transition == Transition::Profile
                && let Some(profile) = &rule.profile
                && !self.is_loaded(profile)?
            {
                return Err(Refusal::new(format!("The profile {profile} is not loaded.")).into());
            }
        }
        Ok(())
    }

    fn loaded(&self) -> Result<String, Error> {
        let profiles = fs::read(self.security.join("profiles"))?;
        Ok(String::from_utf8_lossy(&profiles).into_owned())
    }
}
