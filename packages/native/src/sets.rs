//! Rule sets that several programs share, kept in `abstractions/palladium`.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use palladium_domain::Refusal;
use palladium_domain::policy::{Source, declared_labels, digest, with_local};
use palladium_domain::rule::{Rule, set_file, set_include};
use palladium_domain::set::RuleSet;
use serde::Serialize;

use crate::change::{Removal, SavedSet, check_revision};
use crate::desktop::Profile;
use crate::files::{Trust, check_folder, read_policy};
use crate::mode::{Mode, Running};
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetProblem {
    pub filename: String,
    pub name: Option<String>,
    pub missing: bool,
    pub reason: String,
    pub profiles: Vec<String>,
}

struct SetUpdate<'a> {
    file: &'a str,
    text: &'a str,
    recovering: bool,
}

impl System {
    /// Profile filenames using this set, including files Palladium leaves read-only.
    pub fn set_users(&self, name: &str) -> Result<Vec<String>, Error> {
        Ok(self
            .users(name, Trust::Any)?
            .into_iter()
            .map(|(filename, _)| filename)
            .collect())
    }

    /// Captures the versions behind a rule list for an operation that needs review.
    pub fn set_revisions(&self, rules: &[Rule]) -> Result<BTreeMap<String, String>, Error> {
        Ok(self
            .rule_sets(rules, Trust::Any)?
            .into_iter()
            .map(|stored| (stored.set.name, stored.revision))
            .collect())
    }

    pub(crate) fn rule_sets(&self, rules: &[Rule], trust: Trust) -> Result<Vec<StoredSet>, Error> {
        let mut sets = Vec::new();
        for rule in rules {
            if let Rule::Set(rule) = rule {
                let stored = self.read_set(&set_file(&rule.name)?, trust)?;
                // Another spelling reads the same file, but hides who uses the set.
                if stored.set.name != rule.name {
                    return Err(Refusal::new(format!(
                        "The rule set is called {}.",
                        stored.set.name
                    ))
                    .into());
                }
                sets.push(stored);
            }
        }
        Ok(sets)
    }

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

    /// Includes broken files and the sets named by profiles even when their files are missing.
    pub fn set_problems(&self, profiles: &[Profile]) -> Vec<SetProblem> {
        let mut files = BTreeMap::<String, (Option<String>, Vec<String>)>::new();
        for entry in fs::read_dir(self.set_folder())
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Ok(file) = entry.file_name().into_string()
                && set_file(&file).is_ok_and(|normalized| normalized == file)
            {
                files.entry(file).or_default();
            }
        }
        for profile in profiles {
            for rule in &profile.rules {
                if let Rule::Set(rule) = rule
                    && let Ok(file) = set_file(&rule.name)
                {
                    let (name, users) = files.entry(file).or_default();
                    name.get_or_insert_with(|| rule.name.clone());
                    if !users.contains(&profile.filename) {
                        users.push(profile.filename.clone());
                    }
                }
            }
        }
        files.into_iter().filter_map(|(filename, (name, profiles))| {
            let reason = self.read_set(&filename, Trust::Any).err()?.to_string();
            let missing = matches!(fs::symlink_metadata(self.set_folder().join(&filename)), Err(error) if error.kind() == ErrorKind::NotFound);
            Some(SetProblem { filename, name, missing, reason, profiles })
        }).collect()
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
            Err(error) => match fs::symlink_metadata(self.set_folder().join(&file)) {
                Err(missing) if missing.kind() == ErrorKind::NotFound => None,
                _ => return Err(error),
            },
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
        self.check_rules(&check, &saved.set.rules, &BTreeMap::new(), trust)?;
        let mut plan = Plan::default();
        let duplicates = self.label_collisions();
        let running = self.running();
        let update = SetUpdate {
            file: &file,
            text: &text,
            recovering: current.is_none(),
        };
        for (filename, local) in self.users(&saved.set.name, trust)? {
            if let Some(problem) = duplicates.get(&filename) {
                return Err(Refusal::new(problem.clone()).into());
            }
            match self.plan_set_user(&filename, &local, &update, trust, running.as_ref()) {
                Ok(Some((changed, current))) => {
                    plan.load.push(changed);
                    plan.undo_load.push(current);
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(Refusal::new(format!(
                        "Cannot update the rule set for {filename}. {error}"
                    ))
                    .into());
                }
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

    fn plan_set_user(
        &self,
        filename: &str,
        local: &[u8],
        update: &SetUpdate<'_>,
        trust: Trust,
        running: Option<&Running>,
    ) -> Result<Option<(Load, Load)>, Error> {
        let policy = match self.inspect(filename, trust) {
            Ok(policy) => policy,
            Err(_) => {
                let vendor = read_policy(&self.profiles.join(filename), trust)?;
                let candidate =
                    with_local(&vendor, filename, &inline(local, update.file, update.text))
                        .ok_or_else(|| {
                            Error::refused("Cannot verify the local include offline.")
                        })?;
                // Verify a dependent we cannot safely reload before it next reads the set.
                self.verify(&candidate)?;
                return Ok(None);
            }
        };
        self.verify(&policy.source.alone(update.text))?;
        let mode = self.mode(filename, &policy.source);
        let compile = |text: &[u8]| -> Result<Load, Error> {
            Ok(Load {
                filename: filename.to_owned(),
                name: policy.source.name.clone(),
                binary: self.compile(text, mode)?,
                mode,
            })
        };
        let current = policy.preview(policy.local.as_deref());
        let changed = compile(&inline(&current, update.file, update.text))?;
        // A missing include has no previous binary to restore. Repair the disk policy for the
        // next reload, without replacing the cache or any currently enforced policy.
        if update.recovering
            || mode == Mode::Off
            || running.is_some_and(|running| running.excludes(&policy.source.name))
        {
            return Ok(None);
        }
        Ok(Some((changed, compile(&current)?)))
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
            self.check_loaded(&profile.name, profile.mode)
                .map_err(|error| {
                    Refusal::new(format!("Cannot reload {}. {error}", profile.filename))
                })?;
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
            let names: Vec<String> = users
                .into_iter()
                .map(|(filename, _)| {
                    read_policy(&self.profiles.join(&filename), Trust::Administrator)
                        .ok()
                        .and_then(|text| declared_labels(&text).into_iter().next())
                        .unwrap_or(filename)
                })
                .collect();
            return Err(Refusal::new(format!(
                "Take this rule set out of these applications first: {}.",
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
    fn users(&self, name: &str, trust: Trust) -> Result<Vec<(String, Vec<u8>)>, Error> {
        let file = set_file(name)?;
        let include = set_include(&file);
        let mut users = Vec::new();
        for filename in self.loadable_profile_names() {
            let path = self.profiles.join("local").join(&filename);
            let local = match read_policy(&path, trust) {
                Ok(content) => content,
                Err(Error::Access(error)) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(Refusal::new(format!(
                        "Cannot check whether {filename} uses this rule set. {error}"
                    ))
                    .into());
                }
            };
            if local
                .split(|byte| *byte == b'\n')
                .any(|line| line.trim_ascii() == include.as_bytes())
            {
                users.push((filename, local));
            }
        }
        Ok(users)
    }

    fn set_folder(&self) -> PathBuf {
        self.profiles.join("abstractions/palladium")
    }
}

pub(crate) fn check_set_revisions(
    sets: &[StoredSet],
    revisions: &BTreeMap<String, String>,
) -> Result<(), Error> {
    for stored in sets {
        if revisions.get(&stored.set.name) != Some(&stored.revision) {
            return Err(Refusal::new(format!(
                "Review the current rules in {} before applying this change.",
                stored.set.name
            ))
            .into());
        }
    }
    Ok(())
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
