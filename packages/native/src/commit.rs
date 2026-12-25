//! A change to the rules of one installed profile.

use std::fs;

use palladium_domain::Refusal;
use palladium_domain::policy::{Policy, Source};
use palladium_domain::rule::{Rule, Transition, UNIX_SETUP, render, set_file};
use serde::{Deserialize, Serialize};

use crate::change::check_revision;
use crate::files::Trust;
use crate::mode::Mode;
use crate::plan::{FileChange, Load, Plan};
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
        self.check_impact(&policy.rules, &request.rules, request.accept_high_impact)?;
        let mode = self.mode(&request.filename, &policy.source);
        if mode != Mode::Off {
            self.check_loaded(&policy.source.name, mode)?;
        }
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
        self.check_unique_label(&request.filename)?;
        check_revision(&policy.revision(), &request.revision)?;
        let local = policy.updated(&request.rules)?;
        self.check_rules(&policy.source, &request.rules, trust)?;
        let candidate = policy.preview(local.as_deref());
        if self.names(&candidate)? != self.own_names(&policy.source)? {
            return Err(unexpected_profile());
        }
        let name = policy.source.name.clone();
        let mode = self.mode(&request.filename, &policy.source);
        let compile = |text: &[u8]| -> Result<Load, Error> {
            Ok(Load {
                filename: request.filename.clone(),
                name: name.clone(),
                binary: self.compile(text, mode)?,
                mode,
            })
        };
        let (before, after) = (compile(&policy.source.text)?, compile(&candidate)?);
        let path = self.profiles.join("local").join(&request.filename);
        let mut plan = Plan {
            files: vec![FileChange::replace(path, policy.local.clone(), local)?],
            ..Plan::default()
        };
        // Rules of an app whose limits are off wait on disk until a person turns them on.
        if mode != Mode::Off {
            plan.undo_load.push(before);
            plan.load.push(after);
        }
        Ok((policy, plan))
    }

    /// The labels in a vendor file: its one profile, with its own hats and child profiles.
    pub(crate) fn own_names(&self, source: &Source) -> Result<Vec<String>, Error> {
        let names = self.names(&source.text)?;
        let child = format!("{}//", source.name);
        let is_own = |name: &String| *name == source.name || name.starts_with(&child);
        if !names.contains(&source.name) || !names.iter().all(is_own) {
            return Err(unexpected_profile());
        }
        Ok(names)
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
                    let stored = self.read_set(&set_file(&rule.name)?, trust)?;
                    // Another spelling reads the same file, but hides who uses the set.
                    if stored.set.name != rule.name {
                        return Err(Refusal::new(format!(
                            "The rule set is called {}.",
                            stored.set.name
                        ))
                        .into());
                    }
                    all.extend(stored.set.rules);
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

    pub(crate) fn check_loaded(&self, name: &str, mode: Mode) -> Result<(), Error> {
        if self.loaded_mode(name)?.as_deref() != Some(mode.kernel_word()) {
            return Err(Error::refused(
                "The limits of this app are not active the way they are saved. Set them again on its page first.",
            ));
        }
        Ok(())
    }

    fn is_enforced(&self, name: &str) -> Result<bool, Error> {
        Ok(self.loaded_mode(name)?.as_deref() == Some(Mode::Enforce.kernel_word()))
    }

    pub(crate) fn is_loaded(&self, name: &str) -> Result<bool, Error> {
        Ok(self.loaded_mode(name)?.is_some())
    }

    /// The kernel's word for how it applies a profile. Only root can read this list.
    pub(crate) fn loaded_mode(&self, name: &str) -> Result<Option<String>, Error> {
        let profiles = fs::read(self.security.join("profiles"))?;
        Ok(String::from_utf8_lossy(&profiles).lines().find_map(|line| {
            let (loaded, mode) = line.strip_suffix(')')?.rsplit_once(" (")?;
            (loaded == name).then(|| mode.to_owned())
        }))
    }

    /// A program sent to a profile that is not loaded cannot start. One that is loaded without
    /// being enforced would let the program do anything, which `Transition::Unconfined` is for.
    pub(crate) fn check_targets(&self, rules: &[Rule]) -> Result<(), Error> {
        for rule in rules {
            if let Rule::Execute(rule) = rule
                && rule.transition == Transition::Profile
            {
                match &rule.profile {
                    Some(profile) => self.check_target(profile)?,
                    None => self.check_own_target(&rule.path)?,
                }
            }
        }
        Ok(())
    }

    fn check_target(&self, profile: &str) -> Result<(), Error> {
        if !self.is_loaded(profile)? {
            return Err(Refusal::new(format!("The profile {profile} is not loaded.")).into());
        }
        if !self.is_enforced(profile)? {
            return Err(Refusal::new(format!(
                "The profile {profile} is loaded but limits nothing. Choose an enforced one."
            ))
            .into());
        }
        Ok(())
    }

    /// The kernel picks the profile here, so one of those for `program` must be enforced.
    fn check_own_target(&self, program: &str) -> Result<(), Error> {
        let names: Vec<String> = self
            .attachments()
            .into_iter()
            .flat_map(|(_, attachments)| attachments)
            .filter(|attachment| attachment.covers(program))
            .map(|attachment| attachment.name)
            .collect();
        for name in &names {
            if self.is_enforced(name)? {
                return Ok(());
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        Err(Refusal::new(format!(
            "{program} has a profile that limits nothing. Add rules to that program first."
        ))
        .into())
    }
}

fn unexpected_profile() -> Error {
    Error::refused("The parser found an unexpected profile. No changes were made.")
}
