//! The unprivileged side. The helper rechecks every decision when a change is applied.

use std::fs::{self, FileType};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use palladium_domain::Refusal;
use palladium_domain::features::Coverage;
use palladium_domain::policy::is_profile_filename;
use palladium_domain::rule::Rule;
use serde::Serialize;

use crate::commit::Request;
use crate::files::{Trust, read_policy};
use crate::{Error, System};

/// A profile file as shown to a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Profile {
    pub filename: String,
    pub name: String,
    pub rules: Vec<Rule>,
    pub revision: String,
    /// Why the profile cannot be edited, or nothing when it can.
    pub problem: Option<String>,
    /// Rules outside Palladium, in plain language.
    pub existing: Vec<String>,
    pub sources: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Discovery {
    pub profiles: Vec<Profile>,
    /// Why no change can be applied on this machine, or nothing when it can.
    pub problem: Option<String>,
}

impl System {
    pub fn discover(&self) -> Discovery {
        let Ok(entries) = fs::read_dir(&self.profiles) else {
            return Discovery {
                profiles: Vec::new(),
                problem: Some(
                    "AppArmor profiles are unavailable. Check the AppArmor installation or try practice mode."
                        .to_owned(),
                ),
            };
        };
        let mut profiles: Vec<Profile> = entries
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|filename| is_profile_filename(filename))
            .map(|filename| self.describe(filename))
            .collect();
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

    pub fn show(&self, filename: &str) -> Result<Profile, Error> {
        let policy = self.inspect(filename, Trust::Any)?;
        let explanation = policy.explain(filename);
        Ok(Profile {
            filename: filename.to_owned(),
            name: policy.source.name.clone(),
            revision: policy.revision(),
            rules: policy.rules,
            problem: None,
            existing: explanation.rules,
            sources: explanation.text,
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
        self.prepare(request, Trust::Any).map(|_| ())
    }

    /// Asks for authorization, applies a request and reads the result back.
    pub fn apply(&self, request: &Request) -> Result<Profile, Error> {
        let payload =
            serde_json::to_vec(request).map_err(|_| Error::refused("Invalid request."))?;
        let mut child = Command::new(&self.pkexec)
            .arg("--disable-internal-agent")
            .arg(&self.helper)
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
                return Err(Error::refused(
                    "Authorization failed. Check that a policy agent is running.",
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

    fn describe(&self, filename: String) -> Profile {
        self.show(&filename).unwrap_or_else(|error| Profile {
            name: filename.clone(),
            rules: Vec::new(),
            revision: String::new(),
            problem: Some(match error {
                Error::Refused(refusal) => refusal.to_string(),
                Error::Cancelled | Error::Busy | Error::Access(_) => {
                    "This profile cannot be read.".to_owned()
                }
            }),
            existing: Vec::new(),
            sources: read_policy(&self.profiles.join(&filename), Trust::Any)
                .map(|source| String::from_utf8_lossy(&source).into_owned())
                .unwrap_or_default(),
            filename,
        })
    }

    fn problem(&self) -> Option<&'static str> {
        let is_enabled = fs::read_to_string(&self.enabled).is_ok_and(|state| state.trim() == "Y");
        if !is_enabled {
            return Some("Cannot confirm AppArmor is enabled. Check your Linux security settings.");
        }
        let is_installed = |path: &Path| path.is_file();
        (!is_installed(&self.helper) || !is_installed(&self.pkexec))
            .then_some("Install Palladium and pkexec to apply changes.")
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
