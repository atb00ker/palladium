//! The brief approval text shown by both the window and polkit. Rule operands stay on stdin.

use std::path::Path;

use palladium_domain::display::one_line;
use palladium_domain::rule::{Access, PathAccess, Rule, Transition, set_file};

use crate::change::Change;
use crate::files::Trust;
use crate::mode::Mode;
use crate::{Error, System};

const SUMMARY_CHANGED: &str =
    "The authorization summary changed. Review the current request and try again.";

impl System {
    pub fn authorization_summary(&self, change: &Change) -> Result<String, Error> {
        self.summarize(change, Trust::Any)
    }

    pub(crate) fn require_summary(
        &self,
        change: &Change,
        summary: &str,
        trust: Trust,
    ) -> Result<(), Error> {
        if self.summarize(change, trust)? != summary {
            return Err(Error::refused(SUMMARY_CHANGED));
        }
        Ok(())
    }

    fn summarize(&self, change: &Change, trust: Trust) -> Result<String, Error> {
        Ok(match change {
            Change::Fragment(edit) => {
                let target = fragment_target(&edit.target);
                let bytes = serde_json::to_vec(edit)
                    .map_err(|_| Error::refused("Invalid rule changes."))?;
                let id = palladium_domain::policy::digest(&bytes);
                format!(
                    "Update {target} ({} in the editor, review {})",
                    rules(
                        edit.rules.len()
                            + edit.paths.len()
                            + edit.capabilities.len()
                            + edit.statements.len()
                    ),
                    &id[..12]
                )
            }
            Change::Source(edit) => {
                let target = fragment_target(&edit.target);
                let bytes = serde_json::to_vec(edit)
                    .map_err(|_| Error::refused("Invalid source changes."))?;
                let id = palladium_domain::policy::digest(&bytes);
                format!(
                    "Apply reviewed AppArmor source changes to {target} (review {})",
                    &id[..12]
                )
            }
            Change::Edit(request) => {
                let policy = self.inspect(&request.filename, trust)?;
                let app = short_name(&policy.source.name);
                let count = rules(request.rules.len());
                let effect = removal_warning(&policy.rules, &request.rules);
                format!("Save {count} for {app}{effect}")
            }
            Change::Add(addition) => {
                let mut apps = addition
                    .paths
                    .iter()
                    .take(3)
                    .map(|path| short_name(path))
                    .collect::<Vec<_>>()
                    .join(", ");
                if addition.paths.len() > 3 {
                    apps.push_str(&format!(" and {} more", addition.paths.len() - 3));
                }
                format!(
                    "Add AppArmor profiles for {apps} with {} each",
                    rules(addition.rules.len())
                )
            }
            Change::Remove(removal) => {
                let profile = self.inspect(&removal.filename, trust)?;
                format!(
                    "Remove the AppArmor profile and limits for {}",
                    short_name(&profile.source.name)
                )
            }
            Change::SaveSet(saved) => {
                let name = short_name(&saved.set.name);
                let count = rules(saved.set.rules.len());
                let effect = if saved.revision.is_some() {
                    let current = self.read_set(&saved.set.file()?, trust)?;
                    removal_warning(&current.set.rules, &saved.set.rules)
                } else {
                    ""
                };
                format!("Save the rule set {name} with {count}{effect}")
            }
            Change::RemoveSet(removal) => {
                let set = self.read_set(&set_file(&removal.filename)?, trust)?;
                format!("Delete the rule set {}", short_name(&set.set.name))
            }
            Change::Switch(switch) => {
                let profile = self.inspect(&switch.filename, trust)?;
                let app = short_name(&profile.source.name);
                match switch.mode {
                    Mode::Enforce => format!("Turn on AppArmor limits for {app}"),
                    Mode::Watch => format!("Switch {app} to Watch Only"),
                    Mode::Off => format!("Turn off AppArmor limits for {app}"),
                }
            }
        })
    }
}

fn fragment_target(target: &crate::fragment::Target) -> String {
    match target {
        crate::fragment::Target::Profile { filename, label } => {
            format!("profile {} in {}", short_name(label), short_name(filename))
        }
        crate::fragment::Target::Shared { name } => format!(
            "shared abstraction {} for all its profiles",
            short_name(name)
        ),
    }
}

fn short_name(name: &str) -> String {
    // Keep arguments brief and safe for desktop agents that format the prompt as markup.
    let name = Path::new(name)
        .file_name()
        .and_then(|part| part.to_str())
        .unwrap_or("application");
    let name = one_line(&name.replace(['<', '>', '&', '"', '\'', '`', '$'], "_"), 48);
    if name.is_empty() {
        "the selected application".to_owned()
    } else {
        name
    }
}

fn rules(count: usize) -> String {
    let noun = if count == 1 { "rule" } else { "rules" };
    format!("{count} {noun}")
}

fn removal_warning(current: &[Rule], proposed: &[Rule]) -> &'static str {
    let removes_blocks = current
        .iter()
        .any(|rule| is_restriction(rule) && !proposed.contains(rule));
    if removes_blocks {
        " and remove restrictions"
    } else if current
        .iter()
        .any(|rule| matches!(rule, Rule::Set(_) | Rule::Abstraction(_)) && !proposed.contains(rule))
    {
        ", which may remove restrictions"
    } else {
        ""
    }
}

fn is_restriction(rule: &Rule) -> bool {
    match rule {
        Rule::File(rule) | Rule::Directory(rule) | Rule::Children(rule) | Rule::Folder(rule) => {
            matches!(rule.access, PathAccess::Block | PathAccess::Readonly)
        }
        Rule::Execute(rule) => rule.transition == Transition::Block,
        Rule::Network(rule) => rule.access == Access::Block,
        Rule::Dbus(rule) => rule.access == Access::Block,
        Rule::Signal(rule) => rule.access == Access::Block,
        Rule::Ptrace(rule) => rule.access == Access::Block,
        Rule::Capability(rule) => rule.access == Access::Block,
        Rule::Mount(rule) => rule.access == Access::Block,
        Rule::Unmount(rule) => rule.access == Access::Block,
        Rule::Bind(rule) => rule.access == Access::Block,
        Rule::Userns(rule) => rule.access == Access::Block,
        Rule::IoUring(rule) => rule.access == Access::Block,
        Rule::Limit(_) => true,
        Rule::Unix(_) | Rule::Set(_) | Rule::Abstraction(_) => false,
    }
}
