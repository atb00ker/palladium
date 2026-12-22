//! Rule sets that several programs share, kept in `abstractions/palladium`.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use palladium_domain::Refusal;
use palladium_domain::policy::{Policy, Source, digest};
use palladium_domain::rule::{render, set_file, set_include};
use palladium_domain::set::RuleSet;
use serde::Serialize;

use crate::change::{Removal, SavedSet, check_revision};
use crate::files::{Trust, check_folder, read_policy};
use crate::mode::Mode;
use crate::plan::{FileChange, Load, Plan};
use crate::{Error, System};

/// Rule sets are written for the same feature ABI as the profiles Palladium adds.
const CHECK: &str = "abi <abi/4.0>,\nprofile check {\n  include if exists <local/check>\n}\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredSet {
    #[serde(flatten)]
    pub set: RuleSet,
    pub filename: String,
    pub revision: String,
}

impl System {
    /// Every rule set that can be read, by name. Edited ones are left to an administrator.
    pub fn sets(&self) -> Vec<StoredSet> {
        let mut sets: Vec<StoredSet> = fs::read_dir(self.set_folder())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter_map(|file| self.read_set(&file, Trust::Any).ok())
            .collect();
        sets.sort_by_cached_key(|stored| stored.set.name.to_lowercase());
        sets
    }

    pub(crate) fn read_set(&self, file: &str, trust: Trust) -> Result<StoredSet, Error> {
        self.check_abstraction(&format!("palladium/{file}"), trust)?;
        let text = read_policy(&self.set_folder().join(file), trust)?;
        Ok(StoredSet {
            set: RuleSet::parse(file, &text)?,
            filename: file.to_owned(),
            revision: digest(&text),
        })
    }

    /// Compiles a rule set, alone and in every program that uses it, without writing it.
    pub(crate) fn plan_set(&self, saved: &SavedSet, trust: Trust) -> Result<Plan, Error> {
        let file = saved.set.file()?;
        let text = saved.set.text()?;
        let current = match self.read_set(&file, trust) {
            Ok(stored) => Some(stored),
            Err(_) if !self.set_folder().join(&file).exists() => None,
            Err(error) => return Err(error),
        };
        match (&current, &saved.revision) {
            (Some(current), Some(revision)) if current.set.name == saved.set.name => {
                check_revision(&current.revision, revision)?
            }
            (None, None) => {}
            (Some(_), _) => {
                return Err(Error::refused("A rule set with this name already exists."));
            }
            (None, Some(_)) => {
                return Err(Error::refused("This rule set is gone. Refresh the list."));
            }
        }
        let check = Source::parse("check", CHECK.into())?;
        self.check_rules(&check, &saved.set.rules, trust)?;
        let mut plan = Plan::default();
        for (filename, policy) in self.users(&saved.set.name, trust)? {
            self.verify(&policy.source.alone(&render(&saved.set.rules)?))?;
            let mode = self.mode(&filename, &policy.source);
            let compile = |text: &[u8]| -> Result<Load, Error> {
                Ok(Load {
                    name: policy.source.name.clone(),
                    binary: self.compile(text, mode)?,
                    mode,
                })
            };
            let current = policy.preview(policy.local.as_deref());
            let changed = compile(&inline(&current, &file, &text))?;
            // An app whose limits are off reads the set when they are turned on.
            if mode != Mode::Off {
                plan.load.push(changed);
                plan.undo_load.push(compile(&current)?);
            }
        }
        let before = current
            .map(|_| read_policy(&self.set_folder().join(&file), trust))
            .transpose()?;
        plan.files.push(FileChange::replace(
            self.set_folder().join(&file),
            before,
            Some(text.into_bytes()),
        )?);
        Ok(plan)
    }

    pub(crate) fn write_set(&self, saved: &SavedSet) -> Result<(), Error> {
        self.check_folders(Trust::Administrator)?;
        check_folder(&self.profiles.join("abstractions"))?;
        let plan = self.plan_set(saved, Trust::Administrator)?;
        let current = match &saved.revision {
            Some(_) => {
                self.read_set(&saved.set.file()?, Trust::Administrator)?
                    .set
                    .rules
            }
            None => Vec::new(),
        };
        self.check_impact(&current, &saved.set.rules, saved.accept_high_impact)?;
        self.check_targets(&saved.set.rules)?;
        for profile in &plan.load {
            self.check_loaded(&profile.name, profile.mode)?;
        }
        let folder = self.set_folder();
        match fs::create_dir(&folder) {
            Ok(()) => fs::set_permissions(&folder, fs::Permissions::from_mode(0o755))?,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => check_folder(&folder)?,
            Err(error) => return Err(error.into()),
        }
        self.run(&plan)
    }

    pub(crate) fn delete_set(&self, removal: &Removal) -> Result<(), Error> {
        self.check_folders(Trust::Administrator)?;
        let stored = self.read_set(&set_file(&removal.filename)?, Trust::Administrator)?;
        check_revision(&stored.revision, &removal.revision)?;
        let users = self.users(&stored.set.name, Trust::Administrator)?;
        if !users.is_empty() {
            let names: Vec<&str> = users
                .iter()
                .map(|(_, policy)| policy.source.name.as_str())
                .collect();
            return Err(Refusal::new(format!(
                "Take this rule set out of these apps first: {}.",
                names.join(", ")
            ))
            .into());
        }
        let path = self.set_folder().join(&stored.filename);
        let before = read_policy(&path, Trust::Administrator)?;
        self.run(&Plan {
            files: vec![FileChange::replace(path, Some(before), None)?],
            ..Plan::default()
        })
    }

    /// Every profile that uses the set called `name`.
    fn users(&self, name: &str, trust: Trust) -> Result<Vec<(String, Policy)>, Error> {
        let file = set_file(name)?;
        let include = set_include(&file);
        let mut users = Vec::new();
        for filename in self.profile_names() {
            let local = read_policy(&self.profiles.join("local").join(&filename), Trust::Any);
            let is_user = local.is_ok_and(|local| {
                String::from_utf8_lossy(&local)
                    .lines()
                    .any(|line| line == include)
            });
            if is_user {
                let policy = self.inspect(&filename, trust)?;
                users.push((filename, policy));
            }
        }
        Ok(users)
    }

    fn set_folder(&self) -> PathBuf {
        self.profiles.join("abstractions/palladium")
    }
}

/// `policy` with the new text of a set in place of its include, before it is on disk.
fn inline(policy: &[u8], file: &str, text: &str) -> Vec<u8> {
    let include = set_include(file);
    policy
        .split_inclusive(|byte| *byte == b'\n')
        .flat_map(|line| {
            if line.trim_ascii() == include.as_bytes() {
                text.as_bytes()
            } else {
                line
            }
        })
        .copied()
        .collect()
}
