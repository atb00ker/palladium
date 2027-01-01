//! Changes that wait for a person, one private file each in the user's data folder.

use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use palladium_domain::Refusal;
use palladium_domain::display::one_line;
use palladium_domain::rule::Rule;
use palladium_native::change::Change;
use palladium_native::desktop::Profile;
use palladium_native::impact::Line;
use palladium_native::sets::StoredSet;
use palladium_native::{Error, System};
use serde::{Deserialize, Serialize};

const LIMIT: usize = 20;
const REASON_LENGTH: usize = 600;
const SOURCE_LENGTH: usize = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    /// The program that asked, by its own account.
    pub source: String,
    pub reason: String,
    pub change: Change,
}

/// A proposal in plain language, compared with the machine as it is now.
#[derive(Debug, Clone, Serialize)]
pub struct Described {
    #[serde(flatten)]
    pub proposal: Proposal,
    pub title: String,
    pub added: Vec<Line>,
    pub removed: Vec<Line>,
    /// The apps that follow a changed rule set, so the change reaches them too.
    pub reaches: Vec<String>,
    /// Why it cannot be applied any more.
    pub problem: Option<String>,
}

/// The folder that holds the proposals.
#[derive(Debug, Clone)]
pub struct Proposals(PathBuf);

impl Proposals {
    /// The folder of the person who runs this program. Nothing without a home folder.
    pub fn of_user() -> Option<Self> {
        let data = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| Some(std::env::home_dir()?.join(".local/share")))?;
        Some(Self::new(data.join("palladium/proposals")))
    }

    pub fn new(folder: PathBuf) -> Self {
        Self(folder)
    }

    pub fn add(&self, source: &str, reason: &str, change: Change) -> Result<Proposal, Error> {
        if self.list().len() >= LIMIT {
            return Err(Error::refused(
                "Too many changes wait for review. Ask the person to apply or dismiss them in Palladium.",
            ));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let proposal = Proposal {
            id: format!("{:x}", now.as_nanos()),
            source: one_line(source, SOURCE_LENGTH),
            reason: one_line(reason, REASON_LENGTH),
            change: unconfirmed(change),
        };
        let text =
            serde_json::to_vec(&proposal).map_err(|_| Error::refused("Invalid proposal."))?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.0)?;
        // Readers never see half a file, and the temporary file is private from the start.
        let mut file = tempfile::NamedTempFile::new_in(&self.0)?;
        file.write_all(&text)?;
        file.persist(self.path(&proposal.id)?)
            .map_err(|error| error.error)?;
        Ok(proposal)
    }

    /// Every proposal, oldest first. Files that do not read as one are left out.
    pub fn list(&self) -> Vec<Proposal> {
        let mut proposals: Vec<Proposal> = fs::read_dir(&self.0)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| read(&entry.path()))
            .collect();
        proposals.sort_by(|one, other| one.id.cmp(&other.id));
        proposals
    }

    pub fn remove(&self, id: &str) -> Result<(), Error> {
        match fs::remove_file(self.path(id)?) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    pub fn describe(&self, system: &System) -> Vec<Described> {
        let sets = system.sets();
        self.list()
            .into_iter()
            .map(|proposal| describe(system, &sets, proposal))
            .collect()
    }

    fn path(&self, id: &str) -> Result<PathBuf, Error> {
        let is_id = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_hexdigit());
        is_id
            .then(|| self.0.join(format!("{id}.json")))
            .ok_or_else(|| Error::refused("Unknown proposal."))
    }
}

fn read(path: &Path) -> Option<Proposal> {
    let mut proposal: Proposal = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    (path.file_stem()?.to_str()? == proposal.id).then_some(())?;
    if matches!(proposal.change, Change::Fragment(_) | Change::Source(_)) {
        return None;
    }
    proposal.source = one_line(&proposal.source, SOURCE_LENGTH);
    proposal.reason = one_line(&proposal.reason, REASON_LENGTH);
    proposal.change = unconfirmed(proposal.change);
    Some(proposal)
}

/// Only a person can confirm a high-impact rule.
fn unconfirmed(mut change: Change) -> Change {
    match &mut change {
        Change::Fragment(edit) => edit.accept_high_impact = false,
        Change::Source(edit) => edit.confirmed = false,
        Change::Edit(request) => request.accept_high_impact = false,
        Change::Add(addition) => addition.accept_high_impact = false,
        Change::SaveSet(saved) => saved.accept_high_impact = false,
        Change::Switch(switch) => switch.accept_high_impact = false,
        Change::Remove(_) | Change::RemoveSet(_) => {}
    }
    change
}

fn describe(system: &System, sets: &[StoredSet], proposal: Proposal) -> Described {
    let stale = || Refusal::new("These rules changed after this was proposed. Ask again.");
    let set = |filename: &str| sets.iter().find(|set| set.filename == filename);
    let (title, before, after, problem) = match &proposal.change {
        Change::Fragment(_) | Change::Source(_) => gone("Open this file in Your Rules.".to_owned()),
        Change::Edit(request) => match system.show(&request.filename) {
            Ok(profile) => (
                format!("Change the rules of {}", app_name(&profile)),
                profile.rules,
                request.rules.clone(),
                (profile.revision != request.revision
                    || system.set_revisions(&request.rules).ok().as_ref()
                        != Some(&request.set_revisions))
                .then(stale),
            ),
            Err(_) => gone(format!("Change the rules of {}", request.filename)),
        },
        Change::Add(addition) => (
            format!("Add {}", addition.paths.join(", ")),
            Vec::new(),
            addition.rules.clone(),
            (system.set_revisions(&addition.rules).ok().as_ref() != Some(&addition.set_revisions))
                .then(stale),
        ),
        Change::Remove(removal) => match system.show(&removal.filename) {
            Ok(profile) => (
                format!("Remove {} from Palladium", app_name(&profile)),
                profile.rules,
                Vec::new(),
                (profile.revision != removal.revision).then(stale),
            ),
            Err(_) => gone(format!("Remove {} from Palladium", removal.filename)),
        },
        Change::SaveSet(saved) => {
            let current = sets.iter().find(|set| set.set.name == saved.set.name);
            let verb = if current.is_some() {
                "Change"
            } else {
                "Create"
            };
            let was_default = current.is_some_and(|set| set.set.is_default);
            let suffix = match (was_default, saved.set.is_default) {
                (false, true) => " and start new applications with it",
                (true, false) => " and stop starting new applications with it",
                _ => "",
            };
            (
                format!("{verb} the rule set {}{suffix}", saved.set.name),
                current.map(|set| set.set.rules.clone()).unwrap_or_default(),
                saved.set.rules.clone(),
                (current.map(|set| &set.revision) != saved.revision.as_ref()).then(stale),
            )
        }
        Change::RemoveSet(removal) => match set(&removal.filename) {
            Some(set) => (
                format!("Delete the rule set {}", set.set.name),
                set.set.rules.clone(),
                Vec::new(),
                (set.revision != removal.revision).then(stale),
            ),
            None => gone(format!("Delete the rule set {}", removal.filename)),
        },
        // No tool asks for this, so only an edited file can.
        Change::Switch(switch) => (
            format!("Turn the limits of {} on or off", switch.filename),
            Vec::new(),
            Vec::new(),
            Some(Refusal::new(
                "Only you can do this, on the page of the application.",
            )),
        ),
    };
    Described {
        title,
        added: missing(system, &after, &before),
        removed: missing(system, &before, &after),
        reaches: reaches(system, &proposal.change),
        problem: problem.map(|refusal| refusal.to_string()),
        proposal,
    }
}

fn gone(title: String) -> (String, Vec<Rule>, Vec<Rule>, Option<Refusal>) {
    let problem = Refusal::new("This is no longer on your machine.");
    (title, Vec::new(), Vec::new(), Some(problem))
}

fn reaches(system: &System, change: &Change) -> Vec<String> {
    let Change::SaveSet(saved) = change else {
        return Vec::new();
    };
    system
        .set_users(&saved.set.name)
        .unwrap_or_default()
        .into_iter()
        .map(|filename| {
            system
                .show(&filename)
                .map_or(filename, |profile| app_name(&profile).to_owned())
        })
        .collect()
}

pub(crate) fn uses_set(rules: &[Rule], set: &str) -> bool {
    rules
        .iter()
        .any(|rule| matches!(rule, Rule::Set(rule) if rule.name == set))
}

fn missing(system: &System, rules: &[Rule], from: &[Rule]) -> Vec<Line> {
    rules
        .iter()
        .filter(|rule| !from.contains(rule))
        .map(|rule| system.line(rule))
        .collect()
}

fn app_name(profile: &Profile) -> &str {
    profile.app.as_deref().unwrap_or(&profile.name)
}
