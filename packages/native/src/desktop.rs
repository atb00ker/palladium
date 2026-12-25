//! The unprivileged side. The helper rechecks every decision when a change is applied.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, FileType};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::process::Stdio;

use palladium_domain::Refusal;
use palladium_domain::app::App;
use palladium_domain::attachment::Attachment;
use palladium_domain::features::Coverage;
use palladium_domain::policy::{
    Policy, Source, declarations, declared_labels, is_loadable_profile_filename,
    is_profile_filename,
};
use palladium_domain::rule::Rule;
use serde::Serialize;

use crate::change::{Addition, Change, SavedSet};
use crate::commit::Request;
use crate::files::{Trust, read_policy};
use crate::mode::{Running, Status};
use crate::system::command;
use crate::{Error, FORMAT_VERSION, MATCH_HELPER, System};

/// A profile file as shown to a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Profile {
    pub filename: String,
    pub name: String,
    pub rules: Vec<Rule>,
    pub revision: String,
    /// Nothing when the profile cannot be edited.
    pub status: Option<Status>,
    /// Why the profile cannot be edited, or nothing when it can.
    pub problem: Option<String>,
    /// Rules outside Palladium, in plain language.
    pub existing: Vec<String>,
    pub sources: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub declarations: Vec<ProfileDeclaration>,
    /// The program, when Palladium added this profile.
    pub app: Option<String>,
}

/// An individual label in a file that Palladium leaves read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileDeclaration {
    pub label: String,
    pub attachments: Vec<String>,
    pub status: Status,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Discovery {
    pub profiles: Vec<Profile>,
    /// Why no change can be applied on this machine, or nothing when it can.
    pub problem: Option<String>,
}

/// Saved rules whose original profile file disappeared. These rules can be copied into a draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrphanRules {
    pub filename: String,
    pub rules: Vec<Rule>,
    pub suggested_profiles: Vec<String>,
}

impl System {
    pub fn orphan_rules(&self, profiles: &[Profile]) -> Vec<OrphanRules> {
        let local = self.profiles.join("local");
        let mut used: BTreeSet<String> = self.loadable_profile_names().collect();
        let source = Source::parse(
            "recovery",
            b"profile recovery {\n  include if exists <local/recovery>\n}\n".to_vec(),
        )
        .expect("static profile for reading a local fragment");
        for filename in self.loadable_profile_names() {
            if let Ok(text) = read_policy(&self.profiles.join(filename), Trust::Any) {
                for line in String::from_utf8_lossy(&text).lines() {
                    if let Some(local) = line
                        .trim()
                        .strip_prefix("#include if exists <local/")
                        .and_then(|s| s.strip_suffix('>'))
                    {
                        used.insert(local.to_owned());
                    }
                }
            }
        }
        let mut orphans: Vec<_> = names(&local, |kind| kind.is_file())
            .filter(|file| is_loadable_profile_filename(file) && !used.contains(file))
            .filter_map(|filename| {
                let text = read_policy(&local.join(&filename), Trust::Any).ok()?;
                let policy = Policy::parse(source.clone(), Some(text)).ok()?;
                if policy.rules.is_empty() {
                    return None;
                }
                let program = filename.rsplit('.').next()?;
                let suggested_profiles = profiles
                    .iter()
                    .filter(|profile| {
                        profile.problem.is_none()
                            && (profile.filename == program
                                || profile.name.rsplit('/').next() == Some(program)
                                || profile.name.trim_start_matches('/').replace('/', ".")
                                    == filename)
                    })
                    .map(|profile| profile.filename.clone())
                    .collect();
                Some(OrphanRules {
                    filename,
                    rules: policy.rules,
                    suggested_profiles,
                })
            })
            .collect();
        orphans.sort_by(|left, right| left.filename.cmp(&right.filename));
        orphans
    }

    pub fn discover(&self) -> Discovery {
        if !self.profiles.is_dir() {
            return Discovery {
                profiles: Vec::new(),
                problem: Some(
                    "AppArmor profiles are unavailable. Check the AppArmor installation or try practice mode."
                        .to_owned(),
                ),
            };
        }
        let running = self.running();
        let mut profiles: Vec<Profile> = self
            .profile_names()
            .into_iter()
            .map(|filename| self.describe(filename, running.as_ref()))
            .collect();
        let duplicates = self.label_collisions();
        for profile in &mut profiles {
            profile.note_collision(&duplicates);
        }
        profiles.sort_by_cached_key(|profile| {
            (
                profile.problem.is_some(),
                profile.name.to_lowercase(),
                profile.filename.clone(),
            )
        });
        Discovery {
            profiles,
            problem: self.problem().map(str::to_owned),
        }
    }

    pub(crate) fn profile_names(&self) -> Vec<String> {
        names(&self.profiles, |kind| kind.is_file())
            .filter(|filename| is_profile_filename(filename))
            .collect()
    }

    pub(crate) fn loadable_profile_names(&self) -> impl Iterator<Item = String> {
        self.profile_names()
            .into_iter()
            .filter(|name| is_loadable_profile_filename(name))
    }

    pub fn show(&self, filename: &str) -> Result<Profile, Error> {
        let mut profile = self.read(filename, self.running().as_ref())?;
        profile.note_collision(&self.label_collisions());
        Ok(profile)
    }

    pub(crate) fn check_unique_label(&self, filename: &str) -> Result<(), Error> {
        match self.label_collisions().remove(filename) {
            Some(problem) => Err(Refusal::new(problem).into()),
            None => Ok(()),
        }
    }

    pub(crate) fn label_collisions(&self) -> BTreeMap<String, String> {
        let mut declarations = BTreeMap::<String, Vec<String>>::new();
        for filename in self.loadable_profile_names() {
            if let Ok(text) = read_policy(&self.profiles.join(&filename), Trust::Any) {
                for label in declared_labels(&text) {
                    declarations
                        .entry(label)
                        .or_default()
                        .push(filename.clone());
                }
            }
        }
        let mut collisions = BTreeMap::new();
        for files in declarations.values_mut() {
            files.sort_unstable();
            files.dedup();
            if files.len() > 1 {
                let message = format!(
                    "Several policy files define the same profile. The kernel can enforce only one definition. Check: {}.",
                    files.join(", ")
                );
                for file in files.iter() {
                    collisions
                        .entry(file.clone())
                        .or_insert_with(|| message.clone());
                }
            }
        }
        collisions
    }

    fn read(&self, filename: &str, running: Option<&Running>) -> Result<Profile, Error> {
        let policy = self.inspect(filename, Trust::Any)?;
        let explanation = policy.explain(filename);
        Ok(Profile {
            status: Some(self.status(filename, &policy.source, running)),
            app: App::parse(filename, &policy.source.text).map(|app| app.path().to_owned()),
            filename: filename.to_owned(),
            name: policy.source.name.clone(),
            revision: policy.revision(),
            rules: policy.rules,
            problem: None,
            existing: explanation.rules,
            sources: explanation.text,
            declarations: Vec::new(),
        })
    }

    pub fn coverage(&self) -> Result<Vec<Coverage>, Error> {
        Ok(self.features()?.coverage())
    }

    /// Names a rule can include, such as `fonts` or `ubuntu-browsers.d/java`.
    pub fn abstractions(&self) -> Vec<String> {
        let folder = self.profiles.join("abstractions");
        let mut names = files_below(&folder, "");
        let nested: Vec<String> = folders(&folder)
            .iter()
            .flat_map(|name| files_below(&folder.join(name), &format!("{name}/")))
            .collect();
        names.extend(nested);
        names.sort();
        names
    }

    /// Compiles a request with the installed parser and changes nothing.
    pub fn check(&self, request: &Request) -> Result<(), Error> {
        self.plan_edit(request, Trust::Any).map(|_| ())
    }

    /// Compiles new profiles and changes nothing.
    pub fn check_addition(&self, addition: &Addition) -> Result<(), Error> {
        self.plan_addition(addition, Trust::Any).map(|_| ())
    }

    pub fn check_set(&self, saved: &SavedSet) -> Result<(), Error> {
        self.plan_set(saved, Trust::Any).map(|_| ())
    }

    /// Applies a request and reads the result back.
    pub fn apply(&self, request: &Request) -> Result<Profile, Error> {
        self.authorize(&Change::Edit(request.clone()))?;
        self.read_applied(request)
    }

    pub fn apply_reviewed(&self, request: &Request, summary: &str) -> Result<Profile, Error> {
        self.authorize_reviewed(&Change::Edit(request.clone()), summary)?;
        self.read_applied(request)
    }

    fn read_applied(&self, request: &Request) -> Result<Profile, Error> {
        let profile = self.show(&request.filename).map_err(|_| {
            Error::refused("Applied, but the file cannot be read back. Refresh before editing.")
        })?;
        if profile.rules != request.rules {
            return Err(Error::refused(
                "The file changed after applying. Refresh before editing.",
            ));
        }
        Ok(profile)
    }

    /// Asks for authorization and has the root helper make a change.
    pub fn authorize(&self, change: &Change) -> Result<(), Error> {
        let summary = self.authorization_summary(change)?;
        self.authorize_reviewed(change, &summary)
    }

    pub fn authorize_reviewed(&self, change: &Change, summary: &str) -> Result<(), Error> {
        if let Some(problem) = self.helper_problem() {
            return Err(Error::refused(problem));
        }
        self.require_summary(change, summary, Trust::Any)?;
        let payload = serde_json::to_vec(change).map_err(|_| Error::refused("Invalid request."))?;
        let mut child = command(&self.pkexec)
            .arg("--disable-internal-agent")
            .arg(&self.helper)
            .arg(summary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| {
                Error::refused("Cannot start the authorization helper. Check the installation.")
            })?;
        if let Some(mut stdin) = child.stdin.take()
            && let Err(error) = stdin.write_all(&payload)
            // The exit status explains why the helper went away.
            && error.kind() != ErrorKind::BrokenPipe
        {
            return Err(error.into());
        }
        let output = child.wait_with_output()?;
        match output.status.code() {
            Some(0) => {}
            Some(126) => return Err(Error::Cancelled),
            Some(127) => {
                // Some desktop agents return this even when their prompt was dismissed.
                return Err(Error::refused(
                    "Authorization failed. Try again. If the prompt was missing, check that your desktop’s authentication agent is running.",
                ));
            }
            _ => {
                let message = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                return Err(if message.is_empty() {
                    Error::refused("Apply failed. Refresh and check the profile before retrying.")
                } else {
                    Refusal::new(message).into()
                });
            }
        }
        Ok(())
    }

    fn describe(&self, filename: String, running: Option<&Running>) -> Profile {
        self.read(&filename, running).unwrap_or_else(|error| {
            let text = read_policy(&self.profiles.join(&filename), Trust::Any).unwrap_or_default();
            let declarations = declarations(&text)
                .into_iter()
                .map(|declaration| {
                    let text = String::from_utf8_lossy(declaration.text).into_owned();
                    let attachments = Attachment::read(text.trim_start())
                        .into_iter()
                        .find(|item| item.name == declaration.label)
                        .map_or_else(Vec::new, |item| item.paths);
                    let status = running.map_or(Status::Unknown, |running| {
                        running.observed_status(&declaration.label)
                    });
                    ProfileDeclaration {
                        label: declaration.label,
                        attachments,
                        status,
                        text,
                    }
                })
                .collect();
            Profile {
                name: filename.clone(),
                rules: Vec::new(),
                revision: String::new(),
                status: None,
                problem: Some(match error {
                    Error::Refused(refusal) => refusal.to_string(),
                    Error::Cancelled | Error::Busy | Error::Access(_) => {
                        "This profile cannot be read.".to_owned()
                    }
                }),
                existing: Vec::new(),
                app: None,
                sources: String::from_utf8_lossy(&text).into_owned(),
                declarations,
                filename,
            }
        })
    }

    fn problem(&self) -> Option<&'static str> {
        if !self.is_enabled() {
            return Some("Cannot confirm AppArmor is enabled. Check your Linux security settings.");
        }
        self.helper_problem()
    }

    pub(crate) fn is_enabled(&self) -> bool {
        fs::read_to_string(&self.enabled).is_ok_and(|state| state.trim() == "Y")
    }

    pub(crate) fn helper_problem(&self) -> Option<&'static str> {
        if !self.helper.is_file() || !self.pkexec.is_file() {
            return Some("Install the Palladium helper and polkit to apply changes.");
        }
        let compatible = command(&self.helper)
            .arg("--protocol-version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|output| {
                output.status.success()
                    && output.stdout.strip_suffix(b"\n") == Some(FORMAT_VERSION.as_bytes())
            });
        (!compatible).then_some(MATCH_HELPER)
    }
}

fn files_below(folder: &Path, prefix: &str) -> Vec<String> {
    names(folder, |kind| kind.is_file())
        .map(|name| format!("{prefix}{name}"))
        .collect()
}

fn folders(folder: &Path) -> Vec<String> {
    names(folder, |kind| kind.is_dir()).collect()
}

fn names(folder: &Path, is_wanted: fn(&FileType) -> bool) -> impl Iterator<Item = String> {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(move |entry| entry.file_type().is_ok_and(|kind| is_wanted(&kind)))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.'))
}

impl Profile {
    fn note_collision(&mut self, collisions: &BTreeMap<String, String>) {
        if let Some(reason) = collisions.get(&self.filename) {
            self.status = Some(Status::Unknown);
            for declaration in &mut self.declarations {
                declaration.status = Status::Unknown;
            }
            self.problem = Some(reason.clone());
        }
    }
}
