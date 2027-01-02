//! Reviewed edits of administrator files. Never infer a write target from the display graph.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use palladium_domain::Refusal;
use palladium_domain::fragment::{
    CapabilityChange, Choice, PathChange, PathEntry, Permission, Scoped, Shared, SharedSources,
    Statement, StatementChange, StatementVerification,
};
use palladium_domain::policy::{
    Policy, Source, check_filename, declarations, digest, is_loadable_profile_filename,
};
use palladium_domain::rule::{Access, Capability, Rule, render};
use serde::{Deserialize, Serialize};

use crate::abstraction::{include_name, include_token, includes};
use crate::change::check_revision;
use crate::files::{Trust, check_folder, read_policy};
use crate::mode::Mode;
use crate::plan::{FileChange, Load, Plan};
use crate::system::command;
use crate::{Error, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    Profile { filename: String, label: String },
    Shared { name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FragmentEdit {
    pub target: Target,
    pub revision: String,
    pub rules: Vec<Rule>,
    pub paths: Vec<PathChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<CapabilityChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<StatementChange>,
    pub accept_high_impact: bool,
}

#[derive(Serialize)]
pub struct SourceDocument {
    pub revision: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceDraft {
    pub target: Target,
    pub revision: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceEdit {
    pub target: Target,
    pub revision: String,
    pub capabilities: Vec<CapabilityChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<PathChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<StatementChange>,
    // Keep the existing IPC field name for source review payloads.
    #[serde(
        default,
        rename = "appended_paths",
        skip_serializing_if = "String::is_empty"
    )]
    pub appended_rules: String,
    pub review: String,
    pub confirmed: bool,
}

#[derive(Serialize)]
pub struct SourceReview {
    pub edit: SourceEdit,
    pub preview: Preview,
}

#[derive(Serialize)]
pub struct Fragment {
    pub revision: String,
    pub rules: Vec<Rule>,
    pub paths: Vec<PathEntry>,
    pub capabilities: Vec<Capability>,
    pub statements: Vec<Statement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<SharedSources>,
    pub choices: Vec<Choice>,
}

#[derive(Serialize)]
pub struct Preview {
    pub files: Vec<Revision>,
    pub users: Vec<Consumer>,
    pub confirmations: usize,
}

#[derive(Serialize)]
pub struct Revision {
    name: String,
    before: String,
    after: String,
}

#[derive(Serialize)]
pub struct Consumer {
    filename: String,
    label: String,
    mode: Mode,
}

type Files = BTreeMap<String, Vec<u8>>;

struct Snapshot {
    files: Files,
    directories: BTreeSet<String>,
    size: usize,
    revision: String,
}

const MAX_ENTRIES: usize = 4096;

impl Snapshot {
    fn get(&self, name: &str) -> Result<&[u8], Error> {
        self.files
            .get(name)
            .map(Vec::as_slice)
            .ok_or_else(|| Error::refused("This policy file is missing. Refresh the list."))
    }

    fn collect(&mut self, root: &Path, folder: &str, trust: Trust, depth: u8) -> Result<(), Error> {
        let path = root.join(folder);
        if trust == Trust::Administrator {
            check_folder(&path)?;
        }
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::refused("A policy filename is not valid UTF-8."))?;
            let kind = entry.file_type()?;
            if folder.is_empty() {
                if kind.is_dir() {
                    if !matches!(name.as_str(), "local" | "abstractions" | "tunables" | "abi") {
                        continue;
                    }
                } else if !is_loadable_profile_filename(&name) {
                    continue;
                }
            }
            let key = if folder.is_empty() {
                name
            } else {
                format!("{folder}/{name}")
            };
            if self.files.len() + self.directories.len() >= MAX_ENTRIES || depth > 12 {
                return Err(Error::refused("This policy tree is too large to review."));
            }
            if kind.is_dir() {
                self.directories.insert(key.clone());
                self.collect(root, &key, trust, depth + 1)?;
            } else {
                let bytes = read_policy(&entry.path(), trust).map_err(|_| {
                    Refusal::new(format!(
                        "Cannot verify {key}. Check its permissions and links."
                    ))
                })?;
                self.size += bytes.len();
                if self.size > 32 * 1024 * 1024 {
                    return Err(Error::refused("The policy tree exceeds 32 MiB."));
                }
                self.files.insert(key, bytes);
            }
        }
        Ok(())
    }

    fn read(system: &System, target: &Target, trust: Trust) -> Result<Self, Error> {
        let mut snapshot = Self {
            files: Files::new(),
            directories: BTreeSet::new(),
            size: 0,
            revision: String::new(),
        };
        snapshot.collect(&system.profiles, "", trust, 0)?;
        snapshot.collect_include_folders(&system.profiles, trust)?;
        // Changing the set of recognized statements can shift indices without a file edit.
        let mut input = format!("fragment-v2:{target:?}{:?}", snapshot.directories);
        for (name, bytes) in &snapshot.files {
            let marker = if name.contains('/') {
                None
            } else {
                Some(
                    ["disable", "force-complain"]
                        .map(|kind| system.profiles.join(kind).join(name).exists()),
                )
            };
            input.push_str(&format!("{name:?}{marker:?}{}", digest(bytes)));
        }
        snapshot.revision = digest(input.as_bytes());
        Ok(snapshot)
    }

    fn collect_include_folders(&mut self, root: &Path, trust: Trust) -> Result<(), Error> {
        loop {
            let folders = self
                .files
                .values()
                .flat_map(|bytes| includes(bytes, root))
                .map(|name| name.split('/').next().unwrap_or(name))
                .filter(|name| !self.directories.contains(*name))
                .map(str::to_owned)
                .collect::<BTreeSet<_>>();
            let mut added = false;
            for folder in folders {
                match fs::symlink_metadata(root.join(&folder)) {
                    Ok(metadata) if metadata.is_dir() => {
                        if self.files.len() + self.directories.len() >= MAX_ENTRIES {
                            return Err(Error::refused("This policy tree is too large to review."));
                        }
                        self.directories.insert(folder.clone());
                        self.collect(root, &folder, trust, 1)?;
                        added = true;
                    }
                    Ok(metadata) if metadata.is_file() && self.files.contains_key(&folder) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    _ => {
                        return Err(Refusal::new(format!("Cannot verify include {folder}.")).into());
                    }
                }
            }
            if !added {
                return Ok(());
            }
        }
    }

    fn stage(&self, live: &Path, root: &Path, changed: &Files) -> Result<(), Error> {
        for folder in &self.directories {
            fs::create_dir_all(root.join(folder))?;
        }
        for (name, bytes) in changed {
            fs::write(root.join(name), staged_source(live, name, bytes)?)?;
        }
        for (name, bytes) in &self.files {
            if !changed.contains_key(name) {
                fs::write(root.join(name), staged_source(live, name, bytes)?)?;
            }
        }
        Ok(())
    }
}

/// Rewrite only the parser's disposable copy. The saved include syntax stays intact.
fn staged_source(root: &Path, file: &str, bytes: &[u8]) -> Result<String, Error> {
    let mut source = String::new();
    let invalid = || {
        Refusal::new(format!(
            "{file} has an include Palladium cannot resolve inside {}.",
            root.display()
        ))
    };
    for line in text(bytes)?.split_inclusive('\n') {
        if let Some(token) = include_token(line).map_err(|()| invalid())? {
            let name = include_name(root, token).ok_or_else(invalid)?;
            let (before, after) = line.split_once(token).ok_or_else(invalid)?;
            source.push_str(before);
            source.push('<');
            source.push_str(name);
            source.push('>');
            source.push_str(after);
        } else {
            // The parser also accepts inline includes. Refuse any spelling that is
            // not staged explicitly so it cannot read the live tree during review.
            let (code, comment) = line.split_once('#').unwrap_or((line, ""));
            if comment.starts_with("include")
                || code
                    .split(|character: char| {
                        character.is_ascii_whitespace() || ",{".contains(character)
                    })
                    .any(|word| word == "include")
            {
                return Err(invalid().into());
            }
            source.push_str(line);
        }
    }
    Ok(source)
}

impl Target {
    fn file(&self) -> Result<String, Error> {
        match self {
            Target::Profile { filename, .. } => {
                check_filename(filename)?;
                if !is_loadable_profile_filename(filename) {
                    return Err(Error::refused("Select an installed profile."));
                }
                Ok(filename.clone())
            }
            Target::Shared { name } => {
                check_filename(name)?;
                if name == "palladium" {
                    return Err(Error::refused("Open this rule set in Shared Rules."));
                }
                Ok(format!("abstractions/{name}"))
            }
        }
    }
}

// A missing owner is distinct from a broken or unavailable package database.
fn administrator_file(system: &System, name: &str) -> Result<(), Error> {
    let file = system.profiles.join(name);
    let path = file
        .to_str()
        .ok_or_else(|| Error::refused("Invalid policy name."))?;
    let (tool, options, missing) = if system.package_query.is_file() {
        (
            system.package_query.as_path(),
            vec!["-S", "--"],
            format!("dpkg-query: no path found matching pattern {path}"),
        )
    } else if Path::new("/usr/bin/rpm").is_file() {
        (
            Path::new("/usr/bin/rpm"),
            vec!["-qf", "--"],
            format!("file {path} is not owned by any package"),
        )
    } else if Path::new("/usr/bin/pacman").is_file() {
        (
            Path::new("/usr/bin/pacman"),
            vec!["-Qo", "--"],
            format!("error: No package owns {path}"),
        )
    } else {
        return Err(Error::refused("Cannot check which package owns this file."));
    };
    let query = command(tool).args(options).arg(path).output()?;
    if query.status.success() {
        return Err(Error::refused(
            "A system package owns this file. Its original rules are read only.",
        ));
    }
    let message = [query.stdout, query.stderr].concat();
    if query.status.code() != Some(1) || String::from_utf8_lossy(&message).trim() != missing {
        return Err(Error::refused(
            "Cannot confirm that this file is independent of system packages.",
        ));
    }
    Ok(())
}

fn scoped(snapshot: &Snapshot, filename: &str, label: &str) -> Result<(Scoped, Policy), Error> {
    let scoped = Scoped::parse(filename, snapshot.get(filename)?, label)?;
    let local = snapshot
        .files
        .get(&format!("local/{}", scoped.local))
        .cloned();
    let policy = Policy::parse(scoped.source.clone(), local)?;
    if scoped.installed != policy.owns_local() || !policy.prefix.is_empty() {
        return Err(Error::refused(
            "The private rules file is missing or already in use.",
        ));
    }
    Ok((scoped, policy))
}

fn source_review_id(preview: &Preview) -> Result<String, Error> {
    let bytes = serde_json::to_vec(preview)
        .map_err(|_| Error::refused("Cannot review the AppArmor source changes."))?;
    Ok(digest(&bytes))
}

fn editable_source<'a>(
    snapshot: &'a Snapshot,
    target: &Target,
    file: &str,
) -> Result<(&'a [u8], Shared, Vec<Rule>), Error> {
    let original = snapshot.get(file)?;
    match target {
        Target::Profile { filename, label } => {
            let (scoped, policy) = scoped(snapshot, filename, label)?;
            let body = &original[scoped.body];
            Ok((body, Shared::parse_profile_body(body)?, policy.rules))
        }
        Target::Shared { .. } => {
            let shared = Shared::parse(original)?;
            let rules = shared.rules.clone();
            Ok((original, shared, rules))
        }
    }
}

impl System {
    pub fn fragment_source(&self, target: &Target) -> Result<SourceDocument, Error> {
        let file = target.file()?;
        administrator_file(self, &file)?;
        let snapshot = Snapshot::read(self, target, Trust::Any)?;
        let (original, body, _) = editable_source(&snapshot, target, &file)?;
        if body.capabilities.is_empty()
            && body.paths.is_empty()
            && body.statements.is_empty()
            && !body.can_append_rules
        {
            return Err(Error::refused(
                "There are no supported statements to edit in this source.",
            ));
        }
        let original = text(original)?;
        let crlf = original.contains("\r\n");
        if original.split_inclusive('\n').any(|line| {
            let code = line.strip_suffix("\r\n").unwrap_or(line);
            code.contains('\r') || (crlf && code.ends_with('\n'))
        }) {
            return Err(Error::refused(
                "This source uses mixed line endings. Use Your Rules to change it.",
            ));
        }
        Ok(SourceDocument {
            text: original.to_owned(),
            revision: snapshot.revision,
        })
    }

    pub fn preview_fragment_source(&self, draft: &SourceDraft) -> Result<SourceReview, Error> {
        let file = draft.target.file()?;
        administrator_file(self, &file)?;
        let snapshot = Snapshot::read(self, &draft.target, Trust::Any)?;
        check_revision(&snapshot.revision, &draft.revision)?;
        let (original, source, rules) = editable_source(&snapshot, &draft.target, &file)?;
        let mut changes = source.source_changes(&draft.text)?;
        if matches!(draft.target, Target::Profile { .. })
            && !changes.appended_rules.is_empty()
            && !changes.appended_rules.ends_with('\n')
        {
            // The editor shows the body without the closing brace, which needs its own line.
            changes
                .appended_rules
                .push_str(if original.ends_with(b"\r\n") {
                    "\r\n"
                } else {
                    "\n"
                });
        }
        let fragment = FragmentEdit {
            target: draft.target.clone(),
            revision: draft.revision.clone(),
            rules,
            paths: changes.paths.clone(),
            statements: changes.statements.clone(),
            capabilities: changes.capabilities.clone(),
            accept_high_impact: false,
        };
        let (_, mut preview) =
            self.plan_fragment(&fragment, Trust::Any, &changes.appended_rules)?;
        preview.confirmations = preview.confirmations.max(1);
        let review = source_review_id(&preview)?;
        Ok(SourceReview {
            edit: SourceEdit {
                target: draft.target.clone(),
                revision: draft.revision.clone(),
                capabilities: changes.capabilities,
                paths: changes.paths,
                statements: changes.statements,
                appended_rules: changes.appended_rules,
                review,
                confirmed: false,
            },
            preview,
        })
    }

    pub(crate) fn commit_fragment_source(&self, edit: &SourceEdit) -> Result<(), Error> {
        if !edit.confirmed
            || (edit.capabilities.is_empty()
                && edit.paths.is_empty()
                && edit.statements.is_empty()
                && edit.appended_rules.is_empty())
        {
            return Err(Error::refused(
                "Review and confirm the AppArmor source changes first.",
            ));
        }
        let file = edit.target.file()?;
        administrator_file(self, &file)?;
        let snapshot = Snapshot::read(self, &edit.target, Trust::Administrator)?;
        check_revision(&snapshot.revision, &edit.revision)?;
        let (_, saved, rules) = editable_source(&snapshot, &edit.target, &file)?;
        if edit.paths.iter().any(|change| {
            saved
                .paths
                .get(change.index)
                .is_none_or(|path| change.access == Some(path.access))
        }) {
            return Err(Error::refused(
                "Review the current path permissions before applying.",
            ));
        }
        let fragment = FragmentEdit {
            target: edit.target.clone(),
            revision: edit.revision.clone(),
            rules,
            paths: edit.paths.clone(),
            statements: edit.statements.clone(),
            capabilities: edit.capabilities.clone(),
            accept_high_impact: true,
        };
        let (plan, mut preview) =
            self.plan_fragment(&fragment, Trust::Administrator, &edit.appended_rules)?;
        preview.confirmations = preview.confirmations.max(1);
        if source_review_id(&preview)? != edit.review {
            return Err(Error::refused(
                "The source review has changed. Review the current policy.",
            ));
        }
        administrator_file(self, &file)?;
        let current = Snapshot::read(self, &edit.target, Trust::Administrator)?;
        check_revision(&current.revision, &edit.revision)?;
        for consumer in &preview.users {
            if consumer.mode == Mode::Off {
                if self.is_loaded(&consumer.label)? {
                    return Err(Error::refused("A disabled profile is still loaded."));
                }
            } else {
                self.check_loaded(&consumer.label, consumer.mode)?;
            }
        }
        self.run(&plan)
    }

    pub fn fragment(&self, target: &Target) -> Result<Fragment, Error> {
        let file = target.file()?;
        administrator_file(self, &file)?;
        let snapshot = Snapshot::read(self, target, Trust::Any)?;
        let (rules, paths, capabilities, statements, sources) = match target {
            Target::Profile { filename, label } => {
                self.check_unique_label(filename)?;
                let (scoped, policy) = scoped(&snapshot, filename, label)?;
                let body = Shared::parse_profile_body(&snapshot.get(filename)?[scoped.body])?;
                let sources = (!body.paths.is_empty()
                    || !body.capabilities.is_empty()
                    || !body.statements.is_empty())
                .then(|| body.sources());
                (
                    policy.rules,
                    body.paths,
                    body.capabilities,
                    body.statements,
                    sources,
                )
            }
            Target::Shared { .. } => {
                let shared = Shared::parse(snapshot.get(&file)?)?;
                let sources = shared.sources();
                (
                    shared.rules,
                    shared.paths,
                    shared.capabilities,
                    shared.statements,
                    Some(sources),
                )
            }
        };
        Ok(Fragment {
            rules,
            paths,
            capabilities,
            statements,
            sources,
            choices: Permission::choices(),
            revision: snapshot.revision,
        })
    }

    pub fn preview_fragment(&self, edit: &FragmentEdit) -> Result<Preview, Error> {
        self.plan_fragment(edit, Trust::Any, "")
            .map(|(_, preview)| preview)
    }

    pub(crate) fn commit_fragment(&self, edit: &FragmentEdit) -> Result<(), Error> {
        let (plan, _) = self.plan_fragment(edit, Trust::Administrator, "")?;
        self.check_targets(&edit.rules)?;
        administrator_file(self, &edit.target.file()?)?;
        let current = Snapshot::read(self, &edit.target, Trust::Administrator)?;
        check_revision(&current.revision, &edit.revision)?;
        for profile in &plan.load {
            self.check_loaded(&profile.name, profile.mode)?;
        }
        self.run(&plan)
    }

    fn plan_fragment(
        &self,
        edit: &FragmentEdit,
        trust: Trust,
        appended_rules: &str,
    ) -> Result<(Plan, Preview), Error> {
        let file = edit.target.file()?;
        administrator_file(self, &file)?;
        self.check_folders(trust)?;
        let snapshot = Snapshot::read(self, &edit.target, trust)?;
        check_revision(&snapshot.revision, &edit.revision)?;
        render(&edit.rules)?;
        if edit.rules.iter().any(|rule| matches!(rule, Rule::Set(_))) {
            return Err(Error::refused(
                "Choose individual rules or an installed abstraction here.",
            ));
        }
        let mut changes = Files::new();
        let mut confirmations = 0;
        let mut fixed_rules = FixedRules::default();
        let mut handwritten_rules = Vec::new();
        let mut appended_feature_rules = Vec::new();
        let current = match &edit.target {
            Target::Profile { filename, label } => {
                let (scoped, policy) = scoped(&snapshot, filename, label)?;
                let edits_body = !edit.paths.is_empty()
                    || !edit.capabilities.is_empty()
                    || !edit.statements.is_empty()
                    || !appended_rules.is_empty();
                let needs_local = !edits_body || policy.rules != edit.rules;
                if edits_body {
                    let original = snapshot.get(filename)?;
                    let body = Shared::parse_profile_body(&original[scoped.body.clone()])?;
                    let updated = body.updated_source(
                        &[],
                        &edit.paths,
                        &edit.capabilities,
                        &edit.statements,
                        appended_rules,
                    )?;
                    let revised = [
                        &original[..scoped.body.start],
                        &updated,
                        &original[scoped.body.end..],
                    ]
                    .concat();
                    let validated = Scoped::parse(filename, &revised, label)?;
                    let next = if needs_local && !scoped.installed {
                        validated.updated
                    } else {
                        revised
                    };
                    changes.insert(filename.clone(), next);
                    confirmations += path_confirmations(&body, &edit.paths);
                    fixed_rules.source = body.changed_lines(&edit.paths)?;
                    let appended = body.appended_rule_verification(appended_rules)?;
                    fixed_rules.source.push_str(&appended.source);
                    fixed_rules.pivot_root = appended.pivot_root;
                    appended_feature_rules = appended.typed_rules;
                    confirmations +=
                        capability_changes(&body, &edit.capabilities, &mut handwritten_rules);
                    confirmations += statement_changes(
                        &body,
                        &edit.statements,
                        &mut handwritten_rules,
                        &mut fixed_rules,
                    );
                } else if !scoped.installed {
                    changes.insert(filename.clone(), scoped.updated);
                }
                if needs_local {
                    let local = policy
                        .updated(&edit.rules)?
                        .ok_or_else(|| Error::refused("Add a rule first."))?;
                    changes.insert(format!("local/{}", scoped.local), local);
                }
                policy.rules
            }
            Target::Shared { .. } => {
                let shared = Shared::parse(snapshot.get(&file)?)?;
                let updated = shared.updated_source(
                    &edit.rules,
                    &edit.paths,
                    &edit.capabilities,
                    &edit.statements,
                    appended_rules,
                )?;
                confirmations += path_confirmations(&shared, &edit.paths);
                confirmations +=
                    capability_changes(&shared, &edit.capabilities, &mut handwritten_rules);
                fixed_rules.source = shared.changed_lines(&edit.paths)?;
                let appended = shared.appended_rule_verification(appended_rules)?;
                fixed_rules.source.push_str(&appended.source);
                fixed_rules.pivot_root = appended.pivot_root;
                appended_feature_rules = appended.typed_rules;
                confirmations += statement_changes(
                    &shared,
                    &edit.statements,
                    &mut handwritten_rules,
                    &mut fixed_rules,
                );
                changes.insert(file, updated);
                shared.rules
            }
        };
        if trust == Trust::Administrator {
            if confirmations > 0 && !edit.accept_high_impact {
                return Err(Error::refused("Confirm the permission changes first."));
            }
            self.check_impact(&current, &edit.rules, edit.accept_high_impact)?;
        }
        if fixed_rules.pivot_root || !appended_feature_rules.is_empty() {
            let features = self.features()?;
            if fixed_rules.pivot_root {
                features.check_pivot_root()?;
            }
            // The loader compiles appended statements together in the selected profile's ABI.
            features.check(&appended_feature_rules)?;
        }
        let new_rules = edit
            .rules
            .iter()
            .filter(|rule| !current.contains(rule))
            .cloned()
            .collect::<Vec<_>>();
        let stage = tempfile::tempdir()?;
        let previous = stage.path().join("original");
        let proposed = stage.path().join("proposed");
        fs::create_dir(&previous)?;
        fs::create_dir(&proposed)?;
        snapshot.stage(&self.profiles, &previous, &Files::new())?;
        snapshot.stage(&self.profiles, &proposed, &changes)?;
        let mut plan = Plan::default();
        let mut preview = Preview {
            files: vec![],
            users: vec![],
            confirmations,
        };
        let loader = Loader {
            system: self,
            snapshot: &snapshot,
            changes: &changes,
            edit,
            stage: &proposed,
            previous: &previous,
            fixed_source_rules: &fixed_rules.source,
            handwritten_rules: &handwritten_rules,
            new_rules: &new_rules,
            trust,
        };
        loader.prepare(&mut plan, &mut preview)?;
        // Install a new private fragment before the profile which references it.
        let mut changes: Vec<_> = changes.into_iter().collect();
        changes.sort_by_key(|(name, _)| !name.starts_with("local/"));
        for (name, after) in changes {
            let before = snapshot.files.get(&name).cloned();
            preview.files.push(Revision {
                name: name.clone(),
                before: text(before.as_deref().unwrap_or_default())?.to_owned(),
                after: text(&after)?.to_owned(),
            });
            let path = self.profiles.join(name);
            plan.files.push(if before.is_none() {
                FileChange::create(path, Some(after))?
            } else {
                FileChange::replace(path, before, Some(after))?
            });
        }
        Ok((plan, preview))
    }
}

// The statement indices have already been checked by Shared::updated.
fn path_confirmations(body: &Shared, changes: &[PathChange]) -> usize {
    changes
        .iter()
        .filter(|change| body.paths[change.index].requires_confirmation(change.access))
        .count()
}

fn capability_changes(
    shared: &Shared,
    changes: &[CapabilityChange],
    rules: &mut Vec<Rule>,
) -> usize {
    let mut confirmations = 0;
    for change in changes {
        let original = &shared.capabilities[change.index];
        if change.access == Some(original.access) {
            continue;
        }
        confirmations += usize::from(original.access == Access::Block);
        if let Some(access) = change.access {
            rules.push(Rule::Capability(Capability {
                name: original.name,
                access,
            }));
        }
    }
    confirmations
}

#[derive(Default)]
struct FixedRules {
    source: String,
    pivot_root: bool,
}

// Indices and statement shapes were checked by Shared::updated_with_statements.
fn statement_changes(
    shared: &Shared,
    changes: &[StatementChange],
    typed: &mut Vec<Rule>,
    fixed: &mut FixedRules,
) -> usize {
    let mut confirmations = 0;
    for change in changes {
        let original = &shared.statements[change.index];
        if change.access == Some(original.access) {
            continue;
        }
        confirmations += 1;
        if let Some(access) = change.access {
            match original.verification(access) {
                StatementVerification::Typed(rule) => typed.push(rule),
                // Rule::Network covers IPv4 and IPv6 only. Compile the literal instead.
                StatementVerification::AllSockets => fixed.source.push_str(match access {
                    Access::Allow => "network,\n",
                    Access::Block => "audit deny network,\n",
                }),
                StatementVerification::PivotRoot => {
                    fixed.pivot_root = true;
                    fixed.source.push_str(match access {
                        Access::Allow => "pivot_root,\n",
                        Access::Block => "audit deny pivot_root,\n",
                    });
                }
            }
        }
    }
    confirmations
}

fn text(bytes: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(bytes).map_err(|_| Error::refused("Cannot review non-UTF-8 policy."))
}

// A shared file can also have consumers with the ordinary, matching local include.
// They are compiled in full, without editing their source or local overrides.
struct Input {
    source: Source,
    original: Vec<u8>,
}

impl Input {
    fn read(file: &str, bytes: &[u8], label: &str) -> Result<Self, Error> {
        if let Ok(source) = Source::parse(file, bytes.to_owned())
            && source.name == label
        {
            return Ok(Self {
                source,
                original: bytes.to_owned(),
            });
        }
        let scoped = Scoped::parse(file, bytes, label)
            .map_err(|error| Refusal::new(format!("{file} ({label}): {error}")))?;
        Ok(Self {
            source: scoped.source,
            original: scoped.original,
        })
    }
}

struct Loader<'a> {
    system: &'a System,
    snapshot: &'a Snapshot,
    changes: &'a Files,
    stage: &'a Path,
    previous: &'a Path,
    fixed_source_rules: &'a str,
    handwritten_rules: &'a [Rule],
    new_rules: &'a [Rule],
    edit: &'a FragmentEdit,
    trust: Trust,
}

impl Loader<'_> {
    fn prepare(&self, plan: &mut Plan, preview: &mut Preview) -> Result<(), Error> {
        let base = self
            .stage
            .to_str()
            .ok_or_else(|| Error::refused("Cannot stage the policy."))?;
        let previous = self
            .previous
            .to_str()
            .ok_or_else(|| Error::refused("Cannot stage the previous policy."))?;
        let process = |file, bytes: &[u8], root| {
            let staged = staged_source(&self.system.profiles, file, bytes)?;
            self.system
                .parse(&["-Q", "-p", "-b", root], staged.as_bytes())
        };
        for (file, original) in &self.snapshot.files {
            if file.contains('/') {
                continue;
            }
            let candidate = self.changes.get(file).unwrap_or(original);
            // Compare actual parser output across all loadable roots. In particular a
            // directory include may pick up a new local file without naming it.
            let before = process(file, original, previous).map_err(|_| {
                Refusal::new(format!("AppArmor could not resolve includes in {file}."))
            })?;
            let after = process(file, candidate, base)
                .map_err(|_| Refusal::new(format!("Check the included rules in {file}.")))?;
            if before == after {
                continue;
            }
            self.system.check_unique_label(file)?;
            let mut labels = declarations(original)
                .into_iter()
                .map(|d| d.label)
                .collect::<Vec<_>>();
            labels.sort();
            let mut previous_labels = self.system.names(original)?;
            previous_labels.sort();
            let staged_candidate = staged_source(&self.system.profiles, file, candidate)?;
            let mut proposed = text(
                &self
                    .system
                    .parse(&["-Q", "-N", "-b", base], staged_candidate.as_bytes())?,
            )?
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
            proposed.sort();
            if labels.is_empty()
                || labels != previous_labels
                || labels != proposed
                || labels.windows(2).any(|pair| pair[0] == pair[1])
            {
                return Err(Error::refused(
                    "The parser found additional or changed profile names.",
                ));
            }
            self.system
                .parse(&["-Q", "-S", "-b", base], staged_candidate.as_bytes())?;
            let initial = preview.users.len();
            for label in labels {
                let old = Input::read(file, original, &label)?;
                let new = Input::read(file, candidate, &label)?;
                if process(file, &old.original, previous)? == process(file, &new.original, base)? {
                    continue;
                }
                if let Target::Profile {
                    filename,
                    label: chosen,
                } = &self.edit.target
                    && (filename != file || chosen != &label)
                {
                    return Err(Error::refused("Another profile uses these private rules."));
                }
                self.prepare_label(file, &old, &new, base, plan, preview)?;
            }
            if preview.users.len() == initial {
                return Err(Error::refused("Cannot isolate the affected profiles."));
            }
        }
        if preview.users.is_empty() {
            return Err(Error::refused(
                "No installed profile uses this change. Check the included rules.",
            ));
        }
        Ok(())
    }

    fn prepare_label(
        &self,
        file: &str,
        old: &Input,
        new: &Input,
        base: &str,
        plan: &mut Plan,
        preview: &mut Preview,
    ) -> Result<(), Error> {
        let name = &old.source.name;
        let candidate = staged_source(&self.system.profiles, file, &new.original)?;
        if self.system.names(&old.original)? != [name.as_str()]
            || text(
                &self
                    .system
                    .parse(&["-Q", "-N", "-b", base], candidate.as_bytes())?,
            )?
            .trim()
                != name
        {
            return Err(Error::refused("Could not isolate a single profile."));
        }
        self.system
            .check_rules(&old.source, self.new_rules, &BTreeMap::new(), self.trust)?;
        for rule in self.handwritten_rules {
            self.system.check_rules(
                &old.source,
                std::slice::from_ref(rule),
                &BTreeMap::new(),
                self.trust,
            )?;
        }
        if !self.fixed_source_rules.is_empty() {
            self.system
                .verify(&old.source.alone(self.fixed_source_rules))?;
        }
        let mode = self.system.mode(file, &old.source);
        if self.trust == Trust::Administrator {
            if mode == Mode::Off {
                if self.system.is_loaded(name)? {
                    return Err(Error::refused("A disabled profile is still loaded."));
                }
            } else {
                self.system.check_loaded(name, mode)?;
            }
        }
        let mut args = vec!["-Q", "-S", "-b", base];
        if mode == Mode::Watch {
            args.push("-C");
        }
        let binary = self.system.parse(&args, candidate.as_bytes())?;
        if binary.is_empty() {
            return Err(Error::refused("AppArmor could not compile this profile."));
        }
        if mode != Mode::Off {
            let load = |binary| Load {
                filename: file.to_owned(),
                name: name.clone(),
                mode,
                binary,
            };
            plan.undo_load
                .push(load(self.system.compile(&old.original, mode)?));
            plan.load.push(load(binary));
        }
        preview.users.push(Consumer {
            filename: file.to_owned(),
            label: name.clone(),
            mode,
        });
        Ok(())
    }
}
