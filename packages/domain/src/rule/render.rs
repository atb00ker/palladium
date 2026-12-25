use std::fmt::Write;

use serde::Serialize;

use crate::Refusal;
use crate::rule::conflict::check_pair;
use crate::rule::literal::{check_name, check_path, check_profile};
use crate::rule::{
    Abstraction, Access, Bind, Dbus, DbusAction, Execute, Family, Limit, Mount, Network,
    PathAccess, PathRule, Resource, Review, Rule, Signal, Transition, Unix, UnixAction,
};

const RULE_LIMIT: usize = 64;
const POLICY_LIMIT: usize = 32_000;
/// The largest number JavaScript holds exactly.
const JSON_LIMIT: u64 = (1 << 53) - 1;

/// The policy text of a list of rules, and what each one means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub policy: String,
    pub rules: Vec<Review>,
}

pub fn preview(rules: &[Rule]) -> Result<Preview, Refusal> {
    Ok(Preview {
        policy: render(rules)?,
        rules: rules.iter().map(Rule::review).collect(),
    })
}

/// Checks the rules, alone and together, and writes them as AppArmor policy.
pub fn render(rules: &[Rule]) -> Result<String, Refusal> {
    if rules.len() > RULE_LIMIT {
        return Err(Refusal::new("Use up to 64 rules per profile."));
    }
    let mut policy = String::new();
    for (index, rule) in rules.iter().enumerate() {
        rule.check()?;
        for previous in &rules[..index] {
            check_pair(previous, rule)?;
        }
        for line in rule.lines() {
            policy.push_str(&line);
            policy.push('\n');
        }
    }
    if policy.len() > POLICY_LIMIT {
        return Err(Refusal::new(
            "These rules are too long. Use fewer or shorter paths.",
        ));
    }
    Ok(policy)
}

impl Rule {
    fn check(&self) -> Result<(), Refusal> {
        match self {
            Self::File(rule)
            | Self::Directory(rule)
            | Self::Children(rule)
            | Self::Folder(rule) => rule.check(),
            Self::Execute(rule) => check_execute(rule),
            Self::Unix(rule) => check_name(&rule.name, "/_.:+-", "socket name"),
            Self::Dbus(rule) => check_dbus(rule),
            Self::Signal(rule) => check_profile(&rule.peer),
            Self::Ptrace(rule) => check_profile(&rule.peer),
            Self::Mount(rule) => check_mount(rule),
            Self::Bind(rule) => {
                check_path(&rule.source)?;
                check_path(&rule.target)
            }
            Self::Unmount(rule) => check_path(&rule.target),
            Self::Limit(rule) => check_limit(rule),
            Self::Abstraction(rule) => check_abstraction(rule),
            Self::Set(rule) => set_file(&rule.name).map(|_| ()),
            Self::Network(_) | Self::Capability(_) | Self::Userns(_) | Self::IoUring(_) => Ok(()),
        }
    }

    fn lines(&self) -> Vec<String> {
        match self {
            Self::File(rule) => rule.lines(&[""]),
            Self::Directory(rule) => rule.lines(&["/"]),
            Self::Children(rule) => rule.lines(&["/", "/*"]),
            Self::Folder(rule) => rule.lines(&["/", "/**"]),
            Self::Execute(rule) => vec![rule.line()],
            Self::Network(rule) => rule.lines(),
            Self::Unix(rule) => rule.lines(),
            Self::Dbus(rule) => vec![rule.line()],
            Self::Signal(rule) => vec![rule.line()],
            Self::Ptrace(rule) => vec![format!(
                "{}ptrace {} peer=\"{}\",",
                rule.access.prefix(),
                rule.action.word(),
                rule.peer
            )],
            Self::Capability(rule) => {
                vec![format!(
                    "{}capability {},",
                    rule.access.prefix(),
                    rule.name.word()
                )]
            }
            Self::Mount(Mount {
                filesystem,
                source,
                target,
                access,
            }) => vec![format!(
                "{}mount fstype={filesystem} \"{source}\" -> \"{target}/\",",
                access.prefix()
            )],
            Self::Bind(Bind {
                source,
                target,
                access,
            }) => vec![format!(
                "{}mount options=(rw, bind) \"{source}/\" -> \"{target}/\",",
                access.prefix()
            )],
            Self::Unmount(rule) => {
                vec![format!(
                    "{}umount \"{}/\",",
                    rule.access.prefix(),
                    rule.target
                )]
            }
            Self::Userns(rule) => vec![format!("{}userns create,", rule.access.prefix())],
            Self::IoUring(rule) => {
                vec![format!(
                    "{}io_uring {},",
                    rule.access.prefix(),
                    rule.action.word()
                )]
            }
            Self::Limit(rule) => vec![rule.line()],
            Self::Abstraction(rule) => vec![format!("include <abstractions/{}>", rule.name)],
            Self::Set(rule) => {
                set_file(&rule.name).map_or_else(|_| Vec::new(), |file| vec![set_include(&file)])
            }
        }
    }
}

impl Access {
    fn prefix(self) -> &'static str {
        match self {
            Self::Allow => "",
            Self::Block => "audit deny ",
        }
    }
}

impl PathRule {
    fn check(&self) -> Result<(), Refusal> {
        check_path(&self.path)?;
        if self.protect_location
            && (self.owner || !matches!(self.access, PathAccess::Readonly | PathAccess::Block))
        {
            return Err(Refusal::new(
                "Protecting the location requires Read Only or Block Access for all owners.",
            ));
        }
        Ok(())
    }

    fn lines(&self, suffixes: &[&str]) -> Vec<String> {
        let owner = if self.owner { "owner " } else { "" };
        let mut lines: Vec<String> = suffixes
            .iter()
            .flat_map(|suffix| {
                let target = format!("{owner}\"{}{suffix}\"", self.path);
                match self.access {
                    PathAccess::Read => vec![format!("{target} r,")],
                    PathAccess::Readonly => {
                        vec![format!("{target} r,"), format!("audit deny {target} wlk,")]
                    }
                    PathAccess::Write => vec![format!("{target} rwk,")],
                    PathAccess::Block => vec![format!("audit deny {target} rwklmx,")],
                }
            })
            .collect();
        if self.protect_location {
            let mut path = self.path.as_str();
            while let Some((parent, _)) = path.rsplit_once('/') {
                if parent.is_empty() {
                    break;
                }
                lines.push(format!("audit deny \"{parent}/\" w,"));
                lines.push(format!("audit deny mount \"{parent}/\" -> /**,"));
                path = parent;
            }
            lines.extend(
                suffixes
                    .iter()
                    .map(|suffix| format!("audit deny mount \"{}{suffix}\" -> /**,", self.path)),
            );
        }
        lines
    }
}

impl Execute {
    fn line(&self) -> String {
        let path = &self.path;
        match (self.transition, &self.profile) {
            (Transition::Inherit, _) => format!("\"{path}\" mrix,"),
            (Transition::Profile, Some(profile)) => format!("\"{path}\" Px -> \"{profile}\","),
            (Transition::Profile, None) => format!("\"{path}\" Px,"),
            (Transition::Unconfined, _) => format!("\"{path}\" Ux,"),
            (Transition::Block, _) => format!("audit deny \"{path}\" x,"),
        }
    }
}

impl Network {
    fn lines(&self) -> Vec<String> {
        let families = self
            .family
            .map_or_else(|| vec![Family::Ipv4, Family::Ipv6], |family| vec![family]);
        let transport = self
            .transport
            .map(|transport| format!(" {}", transport.word()))
            .unwrap_or_default();
        families
            .into_iter()
            .map(|family| {
                format!(
                    "{}network {}{transport},",
                    self.access.prefix(),
                    family.word()
                )
            })
            .collect()
    }
}

/// A socket has no address until it is bound or connected, so allowing either also needs these.
pub const UNIX_SETUP: &str = "unix (create, getattr, setattr, getopt, setopt, shutdown) addr=none,";

impl Unix {
    fn lines(&self) -> Vec<String> {
        let rule = match self.action {
            UnixAction::Connect => {
                format!(
                    "unix (connect, send, receive) peer=(addr=\"@{}\"),",
                    self.name
                )
            }
            UnixAction::Listen => format!(
                "unix (bind, listen, accept, send, receive, getattr, setattr, getopt, setopt, shutdown) addr=\"@{}\",",
                self.name
            ),
        };
        vec![UNIX_SETUP.to_owned(), rule]
    }
}

impl Dbus {
    fn line(&self) -> String {
        let action = match self.action {
            DbusAction::Call => "send",
            DbusAction::Receive => "receive",
            DbusAction::Own => "bind",
        };
        let mut line = format!(
            "{}dbus {action} bus={}",
            self.access.prefix(),
            self.bus.word()
        );
        for (field, value) in [
            ("path", &self.path),
            ("interface", &self.interface),
            ("member", &self.member),
        ] {
            if let Some(value) = value {
                let _ = write!(line, " {field}=\"{value}\"");
            }
        }
        if let Some(name) = &self.name {
            let _ = match self.action {
                DbusAction::Own => write!(line, " name=\"{name}\""),
                DbusAction::Call | DbusAction::Receive => {
                    write!(line, " peer=(name=\"{name}\")")
                }
            };
        }
        line.push(',');
        line
    }
}

impl Signal {
    fn line(&self) -> String {
        let set = self
            .signal
            .map(|signal| format!(" set=({})", signal.word()))
            .unwrap_or_default();
        format!(
            "{}signal {}{set} peer=\"{}\",",
            self.access.prefix(),
            self.action.word(),
            self.peer
        )
    }
}

impl Limit {
    fn line(&self) -> String {
        let unit = if self.resource == Resource::Cpu {
            "s"
        } else {
            ""
        };
        format!(
            "set rlimit {} <= {}{unit},",
            self.resource.word(),
            self.value
        )
    }
}

fn check_execute(rule: &Execute) -> Result<(), Refusal> {
    check_path(&rule.path)?;
    match (&rule.profile, rule.transition) {
        (None, _) => Ok(()),
        (Some(profile), Transition::Profile) => check_profile(profile),
        (Some(_), _) => Err(Refusal::new(
            "Name a profile only for a program that runs under its own profile.",
        )),
    }
}

fn check_dbus(rule: &Dbus) -> Result<(), Refusal> {
    if rule.by_object
        && (rule.action != DbusAction::Call
            || rule.access != Access::Block
            || rule.name.is_some()
            || rule.path.is_none()
            || rule.interface.is_none())
    {
        return Err(Refusal::new(
            "Blocking by object requires an object path and interface, without a service name.",
        ));
    }
    let is_complete = match rule.action {
        DbusAction::Call => rule.name.is_some() || rule.by_object,
        DbusAction::Receive => rule.interface.is_some() && rule.name.is_none(),
        DbusAction::Own => {
            rule.name.is_some()
                && rule.path.is_none()
                && rule.interface.is_none()
                && rule.member.is_none()
        }
    };
    if !is_complete {
        return Err(Refusal::new(
            "Name the service to call or own, or the interface to receive from.",
        ));
    }
    if let Some(name) = &rule.name {
        check_name(name, "_.-", "D-Bus service name")?;
    }
    if let Some(interface) = &rule.interface {
        check_name(interface, "_.", "D-Bus interface")?;
    }
    if let Some(member) = &rule.member {
        check_name(member, "_", "D-Bus method or signal")?;
    }
    match &rule.path {
        Some(path) if !path.starts_with('/') => {
            Err(Refusal::new("A D-Bus object path starts with /."))
        }
        Some(path) => check_name(path, "/_", "D-Bus object path"),
        None => Ok(()),
    }
}

fn check_mount(rule: &Mount) -> Result<(), Refusal> {
    check_name(&rule.filesystem, "_.-", "filesystem type")?;
    if rule.source.starts_with('/') {
        check_path(&rule.source)?;
    } else {
        check_name(&rule.source, "_.-", "mount source")?;
    }
    check_path(&rule.target)
}

fn check_limit(rule: &Limit) -> Result<(), Refusal> {
    if rule.resource == Resource::RealtimePriority && rule.value > 99 {
        return Err(Refusal::new("Choose a real-time priority up to 99."));
    }
    // Larger numbers lose digits in the desktop's JSON.
    if rule.value > JSON_LIMIT {
        return Err(Refusal::new("Choose a smaller limit."));
    }
    Ok(())
}

/// The file of a rule set under `abstractions/palladium`. Names that differ only in case or
/// punctuation share it.
pub fn set_file(name: &str) -> Result<String, Refusal> {
    let is_literal = |letter: char| letter.is_ascii_alphanumeric() || " -".contains(letter);
    let words: Vec<String> = name
        .split([' ', '-'])
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if words.is_empty() || name.len() > 60 || !name.chars().all(is_literal) {
        return Err(Refusal::new(
            "Name a rule set with up to 60 letters, digits, spaces and hyphens.",
        ));
    }
    Ok(words.join("-"))
}

/// The line that pulls a rule set into a profile.
pub fn set_include(file: &str) -> String {
    format!("include <abstractions/palladium/{file}>")
}

fn check_abstraction(rule: &Abstraction) -> Result<(), Refusal> {
    check_name(&rule.name, "/_.+-", "abstraction name")?;
    if rule
        .name
        .split('/')
        .any(|part| part.is_empty() || part.starts_with('.'))
        || rule.name.starts_with("palladium/")
    {
        return Err(Refusal::new("Choose an installed abstraction."));
    }
    Ok(())
}
