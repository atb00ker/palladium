//! What a person can ask the root helper to do. No request names a policy file by path, a parser,
//! a command or raw policy.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use palladium_domain::Refusal;
use palladium_domain::app::App;
use palladium_domain::policy::{Policy, Source};
use palladium_domain::rule::Rule;
use palladium_domain::set::RuleSet;
use rustix::fs::{FlockOperation, Mode as FileMode, OFlags};
use serde::{Deserialize, Serialize};

use crate::commit::Request;
use crate::files::{Trust, read_policy};
use crate::mode::{Mode, Switch};
use crate::plan::{FileChange, Load, Plan};
use crate::{Error, System};

/// The largest request the helper reads.
pub const REQUEST_LIMIT: usize = 128 * 1024;
const ADDITION_LIMIT: usize = 50;

/// Programs that sign people in, start everything else or change the rules. What they start stays
/// under their profile, so one block could reach the whole session and the way to undo it.
const ESSENTIAL: &[&str] = &[
    "Hyprland",
    "Xorg",
    "Xwayland",
    "agetty",
    "bash",
    "budgie-desktop",
    "budgie-session",
    "budgie-wm",
    "busybox",
    "cinnamon",
    "cinnamon-session",
    "cosmic-comp",
    "cosmic-greeter",
    "cosmic-session",
    "dash",
    "dbus-broker",
    "dbus-broker-launch",
    "dbus-daemon",
    "fish",
    "gdm",
    "gdm-session-worker",
    "gdm-wayland-session",
    "gdm-x-session",
    "gdm3",
    "gnome-session",
    "gnome-session-binary",
    "gnome-shell",
    "greetd",
    "ksh",
    "kwin_wayland",
    "kwin_x11",
    "labwc",
    "lightdm",
    "login",
    "lxqt-session",
    "lxsession",
    "mate-session",
    "muffin",
    "palladium",
    "palladiumctl",
    "plasmashell",
    "polkit-agent-helper-1",
    "polkitd",
    "sddm",
    "sddm-helper",
    "sh",
    "sshd",
    "sshd-session",
    "startplasma-wayland",
    "startplasma-x11",
    "sway",
    "systemd",
    "systemd-executor",
    "tcsh",
    "weston",
    "xfce4-session",
    "xfwm4",
    "zsh",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Edit(Request),
    Fragment(crate::fragment::FragmentEdit),
    Source(crate::fragment::SourceEdit),
    Add(Addition),
    Remove(Removal),
    SaveSet(SavedSet),
    RemoveSet(Removal),
    Switch(Switch),
}

/// Programs to give a profile of their own.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Addition {
    pub paths: Vec<String>,
    /// The rules each of them starts with.
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub set_revisions: BTreeMap<String, String>,
    #[serde(default)]
    pub accept_high_impact: bool,
}

/// A profile that Palladium added, or a rule set, by the name of its file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    pub filename: String,
    pub revision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSet {
    pub set: RuleSet,
    /// The revision the person edited, or nothing for a new set.
    pub revision: Option<String>,
    #[serde(default)]
    pub accept_high_impact: bool,
}

impl System {
    /// Makes a change read from the desktop. Only the root helper calls this.
    pub fn apply_request(&self, payload: &[u8], summary: &str) -> Result<(), Error> {
        if payload.len() > REQUEST_LIMIT {
            return Err(Error::refused("Request too large."));
        }
        let change: Change =
            serde_json::from_slice(payload).map_err(|_| Error::refused(
                "The installed Palladium helper does not know this change. Install the helper of the same version as this application.",
            ))?;
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let lock = rustix::fs::open(&self.lock, flags, FileMode::RUSR | FileMode::WUSR)?;
        match rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Err(rustix::io::Errno::WOULDBLOCK) => return Err(Error::Busy),
            result => result?,
        }
        let result = self
            .require_summary(&change, summary, Trust::Administrator)
            .and_then(|()| match &change {
                Change::Edit(request) => self.commit(request),
                Change::Fragment(edit) => self.commit_fragment(edit),
                Change::Source(edit) => self.commit_fragment_source(edit),
                Change::Add(addition) => self.add_programs(addition),
                Change::Remove(removal) => self.remove_program(removal),
                Change::SaveSet(saved) => self.write_set(saved),
                Change::RemoveSet(removal) => self.delete_set(removal),
                Change::Switch(switch) => self.switch(switch),
            });
        // Closing alone would keep the lock while any process still shares the descriptor.
        rustix::fs::flock(&lock, FlockOperation::Unlock)?;
        result
    }

    fn add_programs(&self, addition: &Addition) -> Result<(), Error> {
        let plan = self.plan_addition(addition, Trust::Administrator)?;
        self.check_impact(&[], &addition.rules, addition.accept_high_impact)?;
        self.check_targets(&addition.rules)?;
        self.run(&plan)
    }

    /// Checks and compiles new profiles without writing or loading them.
    pub(crate) fn plan_addition(&self, addition: &Addition, trust: Trust) -> Result<Plan, Error> {
        if addition.paths.is_empty() || addition.paths.len() > ADDITION_LIMIT {
            return Err(Error::refused("Add between 1 and 50 programs at a time."));
        }
        self.check_folders(trust)?;
        let mut plan = Plan::default();
        for path in &addition.paths {
            self.check_program(path)?;
            let app = App::new(path)?;
            let filename = app.filename();
            if plan.load.iter().any(|profile| profile.name == *path) {
                return Err(Error::refused("Add each program once."));
            }
            if self.is_marked(&filename) {
                return Err(Error::refused(
                    "The limits of this application were turned off by hand earlier. Ask an administrator to clear that first.",
                ));
            }
            let source = Source::parse(&filename, app.profile().into_bytes())?;
            let local_path = self.profiles.join("local").join(&filename);
            let existing = match fs::symlink_metadata(&local_path) {
                Ok(_) => Some(read_policy(&local_path, trust)?),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            };
            let policy = Policy::parse(source, existing)?;
            if policy.local.is_some() && !policy.owns_local() {
                return Err(Error::refused(
                    "An administrator's local file already exists for this program. Its contents were kept.",
                ));
            }
            let local = policy.updated(&addition.rules)?;
            self.check_rules(
                &policy.source,
                &addition.rules,
                &addition.set_revisions,
                trust,
            )?;
            let text = policy.preview(local.as_deref());
            if self.names(&text)? != [path.clone()] {
                return Err(Error::refused(
                    "The parser found an unexpected profile. No changes were made.",
                ));
            }
            plan.load.push(Load {
                filename: filename.clone(),
                name: path.clone(),
                binary: self.compile(&text, Mode::Enforce)?,
                mode: Mode::Enforce,
            });
            plan.undo_unload
                .push((path.clone(), policy.source.text.clone()));
            let change = if policy.owns_local() {
                FileChange::replace(local_path, policy.local, local)?
            } else {
                FileChange::create(local_path, local)?
            };
            plan.files.push(change);
            plan.files.push(FileChange::create(
                self.profiles.join(&filename),
                Some(policy.source.text),
            )?);
        }
        Ok(plan)
    }

    fn remove_program(&self, removal: &Removal) -> Result<(), Error> {
        let policy = self.inspect(&removal.filename, Trust::Administrator)?;
        self.check_unique_label(&removal.filename)?;
        check_revision(&policy.revision(), &removal.revision)?;
        if App::parse(&removal.filename, &policy.source.text).is_none() {
            return Err(Error::refused(
                "Palladium did not add this profile, so it cannot remove it.",
            ));
        }
        if !policy.prefix.is_empty() {
            return Err(Error::refused(
                "An administrator added other rules to this application. Ask them to remove it.",
            ));
        }
        let name = policy.source.name.clone();
        let mode = self.mode(&removal.filename, &policy.source);
        let mut undo_load = Vec::new();
        if mode != Mode::Off {
            undo_load.push(Load {
                filename: removal.filename.clone(),
                name: name.clone(),
                binary: self.compile(&policy.source.text, mode)?,
                mode,
            });
        }
        let local = self.profiles.join("local").join(&removal.filename);
        self.run(&Plan {
            files: vec![
                FileChange::replace(
                    self.profiles.join(&removal.filename),
                    Some(policy.source.text.clone()),
                    None,
                )?,
                FileChange::replace(local, policy.local.clone(), None)?,
            ],
            markers: self.markers(&removal.filename, Mode::Enforce)?,
            unload: vec![(name, policy.source.text)],
            undo_load,
            ..Plan::default()
        })
    }

    /// The program must be what the path says. A link would leave the profile without effect.
    pub(crate) fn check_program(&self, path: &str) -> Result<(), Error> {
        let program = Path::new(path);
        let is_direct = fs::canonicalize(program).is_ok_and(|target| target == program);
        if !is_direct || !program.is_file() {
            return Err(Refusal::new(format!("{path} is not a program on this machine.")).into());
        }
        // Rules on these could lock an administrator out or stop Palladium from undoing them.
        let is_own = program == self.helper || self.parsers.iter().any(|parser| parser == program);
        if is_own || program.metadata()?.mode() & 0o6000 != 0 {
            return Err(Refusal::new(format!(
                "{path} runs with special privileges. Limiting it could lock you out of this machine."
            ))
            .into());
        }
        if is_essential(program) {
            return Err(Refusal::new(format!(
                "{path} starts or protects other programs. Limiting it could lock you out of this machine."
            ))
            .into());
        }
        for (filename, attachments) in self.attachments() {
            if attachments
                .iter()
                .any(|item| !item.is_unconfined && item.covers(path))
            {
                return Err(
                    Refusal::new(format!("{path} is already covered by {filename}.")).into(),
                );
            }
        }
        Ok(())
    }
}

pub(crate) fn check_revision(current: &str, reviewed: &str) -> Result<(), Error> {
    if current != reviewed {
        return Err(Error::refused(
            "Another edit changed these rules. Refresh and review them again.",
        ));
    }
    Ok(())
}

/// Only for programs of the system. A game may be called the same.
pub(crate) fn is_essential(program: &Path) -> bool {
    let is_installed = ["/usr", "/bin", "/sbin", "/lib"]
        .iter()
        .any(|folder| program.starts_with(folder));
    let name = program.file_name().and_then(|name| name.to_str());
    is_installed && name.is_some_and(|name| ESSENTIAL.contains(&name))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::change::{ESSENTIAL, is_essential};

    #[test]
    fn protects_system_session_programs_and_accepts_home_programs_with_the_same_name() {
        for name in ESSENTIAL {
            assert!(is_essential(&Path::new("/usr/bin").join(name)), "{name}");
            assert!(
                !is_essential(&Path::new("/home/alex/Games").join(name)),
                "{name}"
            );
        }
    }
}
