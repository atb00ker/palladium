use palladium_domain::Refusal;
use palladium_domain::rule::{Review, Rule};
use palladium_domain::set::RuleSet;
use palladium_native::change::{Addition, Change, Removal, SavedSet};
use palladium_native::commit::Request;
use palladium_native::desktop::Profile;
use palladium_native::sets::StoredSet;
use palladium_native::{Error, System};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::proposals::{Proposals, uses_set};

/// The kinds of rules as documented for people, so there is one description to keep right.
const GUIDE: &str = include_str!("../../../docs/palladiumctl.md");

/// What a tool found, or a proposal it left for the person.
#[derive(Debug, Clone, PartialEq)]
pub struct Output(pub Value);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    #[serde(default)]
    search: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShowApp {
    app: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditRules {
    app: String,
    #[serde(default)]
    add: Vec<Rule>,
    #[serde(default)]
    remove: Vec<Rule>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddApps {
    paths: Vec<String>,
    #[serde(default)]
    rules: Vec<Rule>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveApp {
    app: String,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteSet {
    name: String,
    is_default: bool,
    rules: Vec<Rule>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveSet {
    name: String,
    reason: String,
}

/// Runs a tool for the client called `source`. Nothing when no tool has that name.
pub fn call(
    system: &System,
    proposals: &Proposals,
    source: &str,
    name: &str,
    arguments: Value,
) -> Option<Result<Output, Error>> {
    let desk = Desk {
        system,
        proposals,
        source,
    };
    let result = match name {
        "list_apps" => read(arguments).map(|Search { search }| desk.list_apps(&search)),
        "get_app" => read(arguments).and_then(|ShowApp { app }| desk.get_app(&app)),
        "list_rule_sets" => read(arguments).map(|Nothing {}| desk.list_sets()),
        "describe_rules" => read(arguments).map(|Nothing {}| desk.describe_rules()),
        "list_proposals" => read(arguments).map(|Nothing {}| desk.list_proposals()),
        "propose_rules" => read(arguments).and_then(|input| desk.propose_rules(input)),
        "propose_apps" => read(arguments).and_then(|input| desk.propose_apps(input)),
        "propose_app_removal" => read(arguments).and_then(|input| desk.propose_removal(&input)),
        "propose_rule_set" => read(arguments).and_then(|input| desk.propose_set(input)),
        "propose_rule_set_removal" => {
            read(arguments).and_then(|input| desk.propose_set_removal(&input))
        }
        _ => return None,
    };
    Some(result.map(Output))
}

fn read<Input: DeserializeOwned>(arguments: Value) -> Result<Input, Error> {
    let arguments = if arguments.is_null() {
        json!({})
    } else {
        arguments
    };
    serde_json::from_value(arguments)
        .map_err(|error| Refusal::new(format!("These arguments do not fit: {error}")).into())
}

struct Desk<'a> {
    system: &'a System,
    proposals: &'a Proposals,
    source: &'a str,
}

impl Desk<'_> {
    fn list_apps(&self, search: &str) -> Value {
        let search = search.to_lowercase();
        let is_wanted = |texts: &[&str]| {
            texts
                .iter()
                .any(|text| text.to_lowercase().contains(&search))
        };
        let discovery = self.system.discover();
        let mut applications = self.system.applications();
        let with_rules: Vec<Value> = discovery
            .profiles
            .iter()
            .filter_map(|profile| {
                let subject = applications.subjects.remove(&profile.filename)?;
                let name = subject.name.as_deref().unwrap_or(&profile.name);
                is_wanted(&[name, &profile.name, &profile.filename]).then(|| {
                    json!({
                        "id": profile.filename,
                        "name": name,
                        "program": profile.app.as_ref().unwrap_or(&profile.name),
                        "origin": subject.origin,
                        "is_limited": subject.is_limiting,
                        "rules_added": profile.rules.len(),
                        "cannot_change": profile.problem,
                    })
                })
            })
            .collect();
        let without_rules: Vec<_> = applications
            .unprotected
            .into_iter()
            .filter(|item| is_wanted(&[&item.name, &item.path]))
            .collect();
        json!({
            "with_rules": with_rules,
            "without_rules": without_rules,
            "problem": discovery.problem,
        })
    }

    fn get_app(&self, app: &str) -> Result<Value, Error> {
        let profile = self.profile(app)?;
        Ok(json!({
            "id": profile.filename,
            "program": profile.app.as_ref().unwrap_or(&profile.name),
            "allows_everything_else": profile.app.is_some(),
            "can_remove": profile.app.is_some(),
            "rules": profile.rules,
            "rules_in_words": self.reviews(&profile.rules),
            "rules_it_came_with": profile.existing,
        }))
    }

    fn list_sets(&self) -> Value {
        let profiles = self.system.discover().profiles;
        let sets: Vec<Value> = self
            .system
            .sets()
            .into_iter()
            .map(|StoredSet { set, .. }| {
                let users: Vec<&str> = profiles
                    .iter()
                    .filter(|profile| uses_set(&profile.rules, &set.name))
                    .map(|profile| profile.filename.as_str())
                    .collect();
                json!({
                    "name": set.name,
                    "is_default": set.is_default,
                    "rules": set.rules,
                    "rules_in_words": self.reviews(&set.rules),
                    "used_by": users,
                })
            })
            .collect();
        json!({ "rule_sets": sets })
    }

    fn describe_rules(&self) -> Value {
        let guide = GUIDE
            .split_once("\n## Rules\n")
            .map_or(GUIDE, |(_, rules)| rules);
        let unsupported: Vec<&str> = self
            .system
            .coverage()
            .unwrap_or_default()
            .into_iter()
            .filter(|item| !item.is_supported)
            .map(|item| item.category)
            .collect();
        json!({
            "guide": guide.trim(),
            "examples": [
                {"kind": "network", "access": "block"},
                {"kind": "folder", "path": "/home/alex/Documents", "access": "readonly"},
                {"kind": "set", "name": "Default Rules"},
            ],
            "folder_scopes": {
                "directory": "Only the names in the folder",
                "children": "The folder and the files directly in it",
                "folder": "The folder and everything below it",
            },
            "not_enforced_here": unsupported,
            "abstractions": self.system.abstractions(),
            "home": std::env::home_dir(),
        })
    }

    fn list_proposals(&self) -> Value {
        let waiting: Vec<Value> = self
            .proposals
            .describe(self.system)
            .into_iter()
            .map(|item| {
                json!({
                    "title": item.title,
                    "reason": item.proposal.reason,
                    "proposed_by": item.proposal.source,
                    "problem": item.problem,
                })
            })
            .collect();
        json!({ "waiting": waiting })
    }

    fn propose_rules(&self, input: EditRules) -> Result<Value, Error> {
        let profile = self.profile(&input.app)?;
        if let Some(rule) = input
            .remove
            .iter()
            .find(|rule| !profile.rules.contains(rule))
        {
            return Err(Refusal::new(format!(
                "The application has no such rule to remove: {}. Use the rules from get_app.",
                rule.review().title
            ))
            .into());
        }
        let mut rules: Vec<Rule> = profile
            .rules
            .iter()
            .filter(|rule| !input.remove.contains(rule))
            .cloned()
            .collect();
        for rule in input.add {
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        if rules == profile.rules {
            return Err(Error::refused("This would change nothing."));
        }
        let request = Request {
            filename: profile.filename,
            revision: profile.revision,
            set_revisions: self.system.set_revisions(&rules)?,
            rules,
            accept_high_impact: false,
        };
        self.system.check(&request)?;
        self.propose(&input.reason, Change::Edit(request))
    }

    fn propose_apps(&self, input: AddApps) -> Result<Value, Error> {
        let mut rules: Vec<Rule> = self
            .system
            .sets()
            .into_iter()
            .filter(|stored| stored.set.is_default)
            .map(|stored| {
                Rule::Set(palladium_domain::rule::Set {
                    name: stored.set.name,
                })
            })
            .collect();
        for rule in input.rules {
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        let addition = Addition {
            paths: input
                .paths
                .iter()
                .map(|path| resolve(path))
                .collect::<Result<_, _>>()?,
            set_revisions: self.system.set_revisions(&rules)?,
            rules,
            accept_high_impact: false,
        };
        self.system.check_addition(&addition)?;
        self.propose(&input.reason, Change::Add(addition))
    }

    fn propose_removal(&self, input: &RemoveApp) -> Result<Value, Error> {
        let profile = self.profile(&input.app)?;
        if profile.app.is_none() {
            return Err(Error::refused(
                "This application came with rules of its own. Remove the added rules instead.",
            ));
        }
        self.propose(
            &input.reason,
            Change::Remove(Removal {
                filename: profile.filename,
                revision: profile.revision,
            }),
        )
    }

    fn propose_set(&self, input: WriteSet) -> Result<Value, Error> {
        let revision = self.find_set(&input.name).map(|stored| stored.revision);
        let saved = SavedSet {
            set: RuleSet {
                name: input.name,
                is_default: input.is_default,
                rules: input.rules,
            },
            revision,
            accept_high_impact: false,
        };
        self.system.check_set(&saved)?;
        self.propose(&input.reason, Change::SaveSet(saved))
    }

    fn propose_set_removal(&self, input: &RemoveSet) -> Result<Value, Error> {
        let stored = self
            .find_set(&input.name)
            .ok_or_else(|| Error::refused("There is no rule set with this name."))?;
        let profiles = self.system.discover().profiles;
        if profiles
            .iter()
            .any(|item| uses_set(&item.rules, &input.name))
        {
            return Err(Error::refused(
                "Applications still use this rule set. Take it out of them first.",
            ));
        }
        self.propose(
            &input.reason,
            Change::RemoveSet(Removal {
                filename: stored.filename,
                revision: stored.revision,
            }),
        )
    }

    fn propose(&self, reason: &str, change: Change) -> Result<Value, Error> {
        let proposal = self.proposals.add(self.source, reason, change)?;
        let described = self
            .proposals
            .describe(self.system)
            .into_iter()
            .find(|item| item.proposal.id == proposal.id);
        Ok(json!({
            "status": "Waiting for the person to review it in the Palladium window. Nothing has changed yet.",
            "title": described.as_ref().map(|item| &item.title),
            "adds": described.as_ref().map(|item| &item.added),
            "removes": described.as_ref().map(|item| &item.removed),
            "reaches": described.as_ref().map(|item| &item.reaches),
        }))
    }

    /// An app whose rules can be changed.
    fn profile(&self, app: &str) -> Result<Profile, Error> {
        let is_listed = self
            .system
            .discover()
            .profiles
            .into_iter()
            .any(|profile| profile.filename == app);
        if !is_listed {
            return Err(Error::refused(
                "No application has this id. Use list_apps to find it, or propose_apps to add it.",
            ));
        }
        self.system.show(app)
    }

    fn reviews(&self, rules: &[Rule]) -> Vec<Review> {
        rules.iter().map(|rule| self.system.review(rule)).collect()
    }

    fn find_set(&self, name: &str) -> Option<StoredSet> {
        self.system
            .sets()
            .into_iter()
            .find(|stored| stored.set.name == name)
    }
}

/// The program behind any links, because AppArmor sees only that.
fn resolve(path: &str) -> Result<String, Error> {
    std::fs::canonicalize(path)
        .ok()
        .filter(|path| path.is_absolute())
        .and_then(|path| path.into_os_string().into_string().ok())
        .ok_or_else(|| Refusal::new(format!("There is no program at {path}.")).into())
}
