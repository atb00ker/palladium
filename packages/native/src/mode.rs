//! Whether the limits of an app are on, only watched or off. The vendor file stays as it is: the
//! two folders that AppArmor itself reads at startup hold the choice.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use palladium_domain::Refusal;
use palladium_domain::attachment::Attachment;
use palladium_domain::policy::Source;
use serde::{Deserialize, Serialize};

use crate::change::{check_revision, is_essential};
use crate::files::{Trust, check_folder};
use crate::plan::{Load, Plan};
use crate::{Error, System};

const DISABLE: &str = "disable";
const COMPLAIN: &str = "force-complain";

/// What the files say, which counts at the next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Enforce,
    /// Logs what the rules do not allow, and lets it happen.
    Watch,
    Off,
}

/// The mode of a profile together with what the kernel does now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    On,
    Watching,
    Off,
    /// The kernel does something else than the files say.
    Inactive,
    /// The kernel does not expose a complete answer for this profile.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Switch {
    pub filename: String,
    pub revision: String,
    pub mode: Mode,
    /// Whether the person confirmed that this takes protection away.
    #[serde(default)]
    pub accept_high_impact: bool,
}

/// How the kernel applies each profile, by name.
#[derive(Default)]
pub(crate) struct Running {
    modes: BTreeMap<String, String>,
    is_partial: bool,
}

impl Running {
    pub(crate) fn observed_status(&self, name: &str) -> Status {
        match self.modes.get(name).map(String::as_str) {
            Some("enforce") => Status::On,
            Some("complain") => Status::Watching,
            None if self.excludes(name) => Status::Inactive,
            _ => Status::Unknown,
        }
    }

    pub(crate) fn excludes(&self, name: &str) -> bool {
        !self.is_partial && !self.modes.contains_key(name)
    }
}

impl Mode {
    pub(crate) fn kernel_word(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Watch => "complain",
            Self::Off => "",
        }
    }
}

impl System {
    pub(crate) fn mode(&self, filename: &str, source: &Source) -> Mode {
        if self.marker(DISABLE, filename).exists() {
            Mode::Off
        } else if source.is_complain || self.marker(COMPLAIN, filename).exists() {
            Mode::Watch
        } else {
            Mode::Enforce
        }
    }

    pub(crate) fn is_marked(&self, filename: &str) -> bool {
        [DISABLE, COMPLAIN]
            .iter()
            .any(|folder| self.marker(folder, filename).exists())
    }

    pub(crate) fn status(
        &self,
        filename: &str,
        source: &Source,
        running: Option<&Running>,
    ) -> Status {
        let mode = self.mode(filename, source);
        let Some(running) = running else {
            return Status::Unknown;
        };
        let observed = running.modes.get(&source.name).map(String::as_str);
        match mode {
            _ if observed.is_none() && running.is_partial => Status::Unknown,
            _ if observed.unwrap_or_default() != mode.kernel_word() => Status::Inactive,
            Mode::Enforce => Status::On,
            Mode::Watch => Status::Watching,
            Mode::Off => Status::Off,
        }
    }

    /// Whether the kernel applies this profile to programs that start now.
    pub(crate) fn is_limited(&self, filename: &str, running: Option<&Running>) -> bool {
        self.inspect(filename, Trust::Any).is_ok_and(|policy| {
            let status = self.status(filename, &policy.source, running);
            matches!(status, Status::On | Status::Watching)
        })
    }

    /// What the kernel says without root. Nothing where it keeps that to itself.
    pub(crate) fn running(&self) -> Option<Running> {
        let mut running = Running::default();
        if let Ok(entries) = fs::read_dir(self.security.join("policy/profiles")) {
            for item in entries {
                let Ok(entry) = item else {
                    running.is_partial = true;
                    continue;
                };
                let path = entry.path();
                let record = fs::read_to_string(path.join("name")).and_then(|name| {
                    fs::read_to_string(path.join("mode")).map(|mode| (name, mode))
                });
                match record {
                    Ok((name, mode)) => {
                        running
                            .modes
                            .insert(name.trim_end().to_owned(), mode.trim_end().to_owned());
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound && !path.exists() => {}
                    Err(_) => running.is_partial = true,
                }
            }
        } else {
            // Some kernels only expose the combined list to the caller.
            let profiles = fs::read_to_string(self.security.join("profiles")).ok()?;
            for line in profiles.lines() {
                if let Some((name, word)) = line.rsplit_once(" (")
                    && let Some(word) = word.strip_suffix(')')
                {
                    running.modes.insert(name.to_owned(), word.to_owned());
                } else {
                    running.is_partial = true;
                }
            }
        }
        Some(running)
    }

    /// Checks a switch and compiles what it loads, without changing anything.
    pub fn check_switch(&self, switch: &Switch) -> Result<(), Error> {
        self.plan_switch(switch, Trust::Any, true).map(|_| ())
    }

    pub(crate) fn switch(&self, switch: &Switch) -> Result<(), Error> {
        if switch.mode != Mode::Enforce && !switch.accept_high_impact {
            return Err(Error::refused(
                "Confirm first that this application may do everything its rules block.",
            ));
        }
        for folder in [DISABLE, COMPLAIN] {
            let folder = self.profiles.join(folder);
            match fs::create_dir(&folder) {
                Ok(()) => fs::set_permissions(&folder, fs::Permissions::from_mode(0o755))?,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => check_folder(&folder)?,
                Err(error) => return Err(error.into()),
            }
        }
        // The person was told what is loaded now, but only root can be sure.
        self.run(&self.plan_switch(switch, Trust::Administrator, false)?)
    }

    fn plan_switch(&self, switch: &Switch, trust: Trust, is_check: bool) -> Result<Plan, Error> {
        let policy = self.inspect(&switch.filename, trust)?;
        self.check_unique_label(&switch.filename)?;
        check_revision(&policy.revision(), &switch.revision)?;
        let source = &policy.source;
        self.own_names(source)?;
        if switch.mode == Mode::Enforce {
            self.check_enforceable(&switch.filename, source)?;
        }
        let text = policy.preview(policy.local.as_deref());
        let compile = |mode| -> Result<Load, Error> {
            Ok(Load {
                filename: switch.filename.clone(),
                name: source.name.clone(),
                binary: self.compile(&text, mode)?,
                mode,
            })
        };
        let unload = || (source.name.clone(), source.text.clone());
        let mut plan = Plan {
            markers: self.markers(&switch.filename, switch.mode)?,
            ..Plan::default()
        };
        if switch.mode == Mode::Off {
            plan.unload.push(unload());
        } else {
            plan.load.push(compile(switch.mode)?);
        }
        if is_check {
            return Ok(plan);
        }
        match self.loaded_mode(&source.name)?.as_deref() {
            None => plan.undo_unload.push(unload()),
            Some("complain") => plan.undo_load.push(compile(Mode::Watch)?),
            Some(_) => plan.undo_load.push(compile(Mode::Enforce)?),
        }
        Ok(plan)
    }

    fn check_enforceable(&self, filename: &str, source: &Source) -> Result<(), Error> {
        if source.is_complain {
            return Err(Refusal::new(format!(
                "The rule file of this application says to only watch, and Palladium does not change that file. An administrator can: sudo aa-enforce {}",
                self.profiles.join(filename).display()
            ))
            .into());
        }
        let text = String::from_utf8_lossy(&source.text);
        let is_lockout = Attachment::read(&text)
            .iter()
            .flat_map(Attachment::programs)
            .any(|program| is_essential(Path::new(program)));
        if is_lockout {
            return Err(Error::refused(
                "This program starts or protects other programs. Limiting it could lock you out of this machine.",
            ));
        }
        Ok(())
    }

    /// The links that make AppArmor use `mode` for a file at the next start.
    pub(crate) fn markers(&self, filename: &str, mode: Mode) -> Result<Vec<Marker>, Error> {
        let profile = self.profiles.join(filename);
        let change =
            |folder, is_wanted| Marker::plan(self.marker(folder, filename), &profile, is_wanted);
        Ok(match mode {
            Mode::Enforce => vec![change(DISABLE, false)?, change(COMPLAIN, false)?],
            Mode::Watch => vec![change(DISABLE, false)?, change(COMPLAIN, true)?],
            Mode::Off => vec![change(DISABLE, true)?],
        })
    }

    fn marker(&self, folder: &str, filename: &str) -> PathBuf {
        self.profiles.join(folder).join(filename)
    }
}

/// One link that comes or goes together with the rest of a plan.
pub(crate) struct Marker {
    path: PathBuf,
    before: Option<PathBuf>,
    after: Option<PathBuf>,
}

impl Marker {
    /// Keeps a link that works already, wherever it leads: AppArmor only looks at its name.
    fn plan(path: PathBuf, profile: &Path, is_wanted: bool) -> Result<Self, Error> {
        let before = match fs::read_link(&path) {
            Ok(target) => Some(target),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(_) => {
                return Err(Error::refused(
                    "An administrator set this by hand in a way Palladium does not change.",
                ));
            }
        };
        let working = before.clone().filter(|_| path.exists());
        let after = is_wanted.then(|| working.unwrap_or_else(|| profile.to_owned()));
        Ok(Self {
            path,
            before,
            after,
        })
    }

    pub(crate) fn install(&self) -> Result<(), Error> {
        self.set(self.after.as_deref())
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn restore(&self) -> Result<(), Error> {
        self.set(self.before.as_deref())
    }

    fn set(&self, target: Option<&Path>) -> Result<(), Error> {
        let current = fs::read_link(&self.path).ok();
        if current.as_deref() == target {
            return Ok(());
        }
        if current.is_some() {
            fs::remove_file(&self.path)?;
        }
        if let Some(target) = target {
            symlink(target, &self.path)?;
        }
        let folder = self.path.parent().unwrap_or(Path::new("/"));
        Ok(File::open(folder)?.sync_all()?)
    }
}
