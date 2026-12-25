//! What AppArmor stopped lately, from the system log, with the change that would allow it.

use std::collections::HashSet;
use std::process::Stdio;

use palladium_domain::denial::{Attempt, Denial};
use palladium_domain::rule::{PathAccess, Rule, check_pair};
use serde::Serialize;
use serde_json::Value;

use crate::System;
use crate::desktop::Profile;
use crate::impact::Line;
use crate::sets::StoredSet;
use crate::system::command;

/// Enough for a day of a chatty app. Older messages are left out first.
const LINE_LIMIT: &str = "--lines=20000";
const ITEM_LIMIT: usize = 200;

const READ_ONLY: &str = "Palladium shows the rules behind this, but cannot change them.";
const CLASH: &str =
    "Another rule you added covers part of this. Change that rule on the page of the app.";

/// One kind of attempt of one app, however often it happened.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Blocked {
    /// The profile file, or nothing when Palladium knows no file for the profile.
    pub filename: Option<String>,
    pub profile: String,
    /// What the program calls itself.
    pub program: String,
    /// The kind of rule that decides it.
    pub kind: &'static str,
    /// Follows "tried to".
    pub title: String,
    pub count: usize,
    /// Milliseconds since 1970.
    pub last: u64,
    /// Whether it happened anyway, because the app was only watched.
    pub was_allowed: bool,
    pub cause: Cause,
    /// Changes that would allow it, the smallest first.
    pub fixes: Vec<Fix>,
    pub note: Option<&'static str>,
}

/// What decided against it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum Cause {
    /// The rules that came with the app do not allow it.
    Profile,
    /// A rule that a person added.
    Rule,
    /// A rule in a shared rule set.
    Set { name: String, filename: String },
}

/// Rules to add and to take out together.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Fix {
    pub add: Vec<Line>,
    pub remove: Vec<Line>,
}

impl System {
    /// The attempts of the last day, the latest first. Nothing when this user may not read the
    /// system log.
    pub fn blocked(&self) -> Option<Vec<Blocked>> {
        let denials = self.denials()?;
        if denials.is_empty() {
            return Some(Vec::new());
        }
        let profiles = self.discover().profiles;
        let attachments = self.attachments();
        let sets = self.sets();
        let mut items: Vec<Blocked> = Vec::new();
        for (time, denial) in denials {
            let known = items
                .iter_mut()
                .find(|item| item.profile == denial.profile && item.title == denial.attempt.title);
            if let Some(item) = known {
                item.count += 1;
                continue;
            }
            // A part of a profile has rules of its own, which Palladium shows but does not change.
            let name = denial.profile.split("//").next().unwrap_or_default();
            let filename = profiles
                .iter()
                .find(|profile| profile.name == name)
                .map(|profile| &profile.filename)
                .or_else(|| {
                    let (filename, _) = attachments
                        .iter()
                        .find(|(_, items)| items.iter().any(|item| item.name == name))?;
                    Some(filename)
                });
            let profile = profiles
                .iter()
                .find(|profile| Some(&profile.filename) == filename);
            let is_part = denial.profile.contains("//");
            let editable = profile.filter(|profile| profile.problem.is_none() && !is_part);
            let Some((cause, fixes)) = self.explain(&denial.attempt, editable, &sets) else {
                continue;
            };
            let note = denial.attempt.note.or_else(|| {
                let is_open = cause == Cause::Profile && fixes.is_empty();
                is_open.then_some(if editable.is_some() { CLASH } else { READ_ONLY })
            });
            items.push(Blocked {
                filename: filename.cloned(),
                program: denial.program,
                kind: denial.attempt.kind,
                title: denial.attempt.title,
                note,
                count: 1,
                last: time,
                was_allowed: denial.was_allowed,
                profile: denial.profile,
                cause,
                fixes,
            });
            if items.len() == ITEM_LIMIT {
                break;
            }
        }
        Some(items)
    }

    /// Why it was stopped and what would allow it. Nothing when the rules allow it by now.
    fn explain(
        &self,
        attempt: &Attempt,
        profile: Option<&Profile>,
        sets: &[StoredSet],
    ) -> Option<(Cause, Vec<Fix>)> {
        let (Some(profile), Some(exact)) = (profile, &attempt.exact) else {
            return Some((Cause::Profile, Vec::new()));
        };
        let used: Vec<&StoredSet> = profile
            .rules
            .iter()
            .filter_map(|rule| match rule {
                Rule::Set(rule) => sets.iter().find(|stored| stored.set.name == rule.name),
                _ => None,
            })
            .collect();
        if let Some(stored) = used
            .iter()
            .find(|stored| stored.set.rules.iter().any(|rule| rule.blocks(exact)))
        {
            let cause = Cause::Set {
                name: stored.set.name.clone(),
                filename: stored.filename.clone(),
            };
            return Some((cause, Vec::new()));
        }
        let blocks: Vec<&Rule> = profile
            .rules
            .iter()
            .filter(|rule| rule.blocks(exact))
            .collect();
        if !blocks.is_empty() {
            return Some((Cause::Rule, vec![self.unblock(&blocks)]));
        }
        let shared = used.iter().flat_map(|stored| &stored.set.rules);
        let is_solved = profile.app.is_some()
            || profile
                .rules
                .iter()
                .chain(shared)
                .any(|rule| rule.allows(exact));
        if is_solved {
            return None;
        }
        let wider = profile
            .rules
            .iter()
            .filter_map(|rule| with_writing(rule).filter(|rule| rule.allows(exact)));
        let fixes = attempt
            .rules
            .iter()
            .cloned()
            .chain(wider)
            .filter_map(|rule| self.fix(rule, &profile.rules))
            .collect();
        Some((Cause::Profile, fixes))
    }

    /// Takes the blocks out. A read-only rule turns into one that also allows changes.
    fn unblock(&self, blocks: &[&Rule]) -> Fix {
        Fix {
            add: blocks
                .iter()
                .filter_map(|rule| with_writing(rule))
                .map(|rule| self.line(&rule))
                .collect(),
            remove: blocks.iter().map(|rule| self.line(rule)).collect(),
        }
    }

    /// Adds `rule` in place of the rules it makes needless. Nothing when it clashes with others.
    fn fix(&self, rule: Rule, current: &[Rule]) -> Option<Fix> {
        let clashes: Vec<&Rule> = current
            .iter()
            .filter(|other| check_pair(other, &rule).is_err())
            .collect();
        clashes.iter().all(|other| rule.allows(other)).then(|| Fix {
            add: vec![self.line(&rule)],
            remove: clashes.iter().map(|other| self.line(other)).collect(),
        })
    }

    /// Reads the log. The kernel and the audit system vouch for these two sources, so an ordinary
    /// program cannot invent an entry. The same event can come from both.
    fn denials(&self) -> Option<Vec<(u64, Denial)>> {
        let sources = ["_TRANSPORT=kernel", "+", "_TRANSPORT=audit"];
        let day = self.journal(&[&["--since=-24h", LINE_LIMIT], &sources[..]].concat());
        if day.is_empty() && self.journal(&["--lines=1", sources[0]]).is_empty() {
            return None;
        }
        let mut seen = HashSet::new();
        let mut denials: Vec<(u64, Denial)> = day
            .lines()
            .filter(|line| line.contains("apparmor="))
            .filter_map(|line| {
                let entry: Value = serde_json::from_str(line).ok()?;
                let message = entry["MESSAGE"].as_str()?;
                let denial = Denial::parse(message)?;
                let event = Event::read(&entry, message)?;
                let time = event.time;
                seen.insert(event).then_some((time, denial))
            })
            .collect();
        denials.sort_by_key(|(time, _)| std::cmp::Reverse(*time));
        Some(denials)
    }

    fn journal(&self, arguments: &[&str]) -> String {
        command(&self.journal)
            .args(["--quiet", "--no-pager", "--output=json"])
            .arg("--output-fields=MESSAGE,_SOURCE_REALTIME_TIMESTAMP,_AUDIT_ID")
            .args(arguments)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default()
    }
}

/// What the audit system numbers an event with.
#[derive(PartialEq, Eq, Hash)]
struct Event {
    /// Milliseconds since 1970.
    time: u64,
    serial: u64,
}

impl Event {
    fn read(entry: &Value, message: &str) -> Option<Self> {
        let number = |field: &str| entry[field].as_str()?.parse::<u64>().ok();
        if let Some(serial) = number("_AUDIT_ID") {
            return Some(Self {
                time: number("_SOURCE_REALTIME_TIMESTAMP")
                    .or_else(|| number("__REALTIME_TIMESTAMP"))?
                    / 1000,
                serial,
            });
        }
        let (_, stamp) = message.split_once("audit(")?;
        let (time, serial) = stamp.split_once(')')?.0.split_once(':')?;
        let (seconds, thousandths) = time.split_once('.')?;
        Some(Self {
            time: seconds.parse::<u64>().ok()?.checked_mul(1000)?
                + thousandths.parse::<u64>().ok()?,
            serial: serial.parse().ok()?,
        })
    }
}

/// The same path rule for reading and writing.
fn with_writing(rule: &Rule) -> Option<Rule> {
    let mut rule = rule.clone();
    let (Rule::File(path) | Rule::Directory(path) | Rule::Children(path) | Rule::Folder(path)) =
        &mut rule
    else {
        return None;
    };
    let is_readable = matches!(path.access, PathAccess::Read | PathAccess::Readonly);
    path.access = PathAccess::Write;
    path.protect_location = false;
    is_readable.then_some(rule)
}
