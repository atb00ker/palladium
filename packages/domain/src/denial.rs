//! Reads what AppArmor logged about an attempt, says it in plain language and names the smallest
//! rules that would allow it.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::rule::{Access, Network, PathAccess, PathRule, Rule, is_hidden, render};

/// Folders below which a whole folder is a sensible thing to share with an app.
const SHARED_ROOTS: [&str; 6] = ["/home", "/media", "/mnt", "/opt", "/run/media", "/srv"];
/// Folders in a home folder that hold keys and passwords.
const PRIVATE: [&str; 7] = [
    ".aws",
    ".gnupg",
    ".kube",
    ".local/share/keyrings",
    ".mozilla",
    ".password-store",
    ".ssh",
];
/// Ubuntu puts programs without a profile of their own in this one once they build a sandbox.
const UBUNTU_SANDBOX: &str = "unprivileged_userns";

const OWN_SANDBOX: &str = "build its own sandbox";

const MOVING_PATH: &str = "This path has another number each time, so a rule for it would not last. An administrator can write one with a pattern.";
const NO_RULE: &str = "Palladium has no rule for this. An administrator can add one by hand.";
const NO_PATH: &str = "AppArmor could not tell which file this was, so no rule can name it.";
const SECRETS: &str = "Keys and passwords are kept here. Few applications have a reason to open them, so allow it only if you know why.";
const UNNAMED_SOCKET: &str =
    "The log does not name the connection. Use Watch Only and try again to see which one it is.";
const SANDBOX: &str = "Your system stops applications it does not know from building their own sandbox. Add this application to Palladium, which lets it.";

/// One attempt that AppArmor stopped, or would have stopped while only watching.
#[derive(Debug, Clone, PartialEq)]
pub struct Denial {
    /// The profile, without the parts for programs it started while only watching.
    pub profile: String,
    /// What the running program calls itself. Any program can choose this name.
    pub program: String,
    pub was_allowed: bool,
    pub attempt: Attempt,
}

/// What a program tried to do.
#[derive(Debug, Clone, PartialEq)]
pub struct Attempt {
    /// The kind of rule that decides it.
    pub kind: &'static str,
    /// Follows "tried to".
    pub title: String,
    /// The narrowest rule that allows it. Nothing when no rule can.
    pub exact: Option<Rule>,
    /// Rules to offer, the narrowest first.
    pub rules: Vec<Rule>,
    pub note: Option<&'static str>,
}

impl Denial {
    /// Reads one log message. Nothing when it is about something else.
    pub fn parse(message: &str) -> Option<Self> {
        let start = message.find("apparmor=\"")?;
        let fields = Fields::read(&message[start..]);
        let was_allowed = match fields.get("apparmor")? {
            "DENIED" => false,
            "ALLOWED" => true,
            _ => return None,
        };
        // D-Bus names the profile of the sender in another field.
        let profile = fields.get("profile").or_else(|| fields.get("label"))?;
        let attempt = if profile == UBUNTU_SANDBOX {
            Attempt::new("userns", OWN_SANDBOX).because(SANDBOX)
        } else {
            fields.attempt()
        };
        Some(Self {
            // Programs started while only watching get a temporary profile below this one.
            profile: profile
                .split("//null-")
                .next()
                .unwrap_or(profile)
                .to_owned(),
            program: visible(fields.get("comm").unwrap_or_default()),
            was_allowed,
            attempt,
        })
    }
}

impl Attempt {
    fn new(kind: &'static str, title: impl Into<String>) -> Self {
        Self {
            kind,
            title: title.into(),
            exact: None,
            rules: Vec::new(),
            note: Some(NO_RULE),
        }
    }

    fn because(self, note: &'static str) -> Self {
        Self {
            note: Some(note),
            ..self
        }
    }

    /// Leaves out rules that Palladium would refuse, such as those for a path with a wildcard.
    fn allow(self, exact: Option<Rule>, wider: Option<Rule>) -> Self {
        let is_writable = |rule: &Rule| render(std::slice::from_ref(rule)).is_ok();
        let Some(exact) = exact.filter(is_writable) else {
            return self;
        };
        let wider = wider.filter(is_writable);
        Self {
            rules: [Some(exact.clone()), wider].into_iter().flatten().collect(),
            exact: Some(exact),
            note: None,
            ..self
        }
    }
}

struct Fields(BTreeMap<String, String>);

impl Fields {
    /// Splits `key="text" key=word`. The kernel writes text with a quote, a space or a control
    /// character as hexadecimal digits without quotes, so a quote always ends a value.
    fn read(message: &str) -> Self {
        let mut fields = BTreeMap::new();
        let mut rest = message;
        while let Some((before, after)) = rest.split_once('=') {
            let key = before.rsplit([' ', ',', '\'']).next().unwrap_or_default();
            let (value, next) = match after.strip_prefix('"') {
                Some(quoted) => {
                    let (value, next) = quoted.split_once('"').unwrap_or((quoted, ""));
                    (value.to_owned(), next)
                }
                None => {
                    let (value, next) = after.split_once(' ').unwrap_or((after, ""));
                    let is_text = ["comm", "name", "profile", "srcname", "target"].contains(&key);
                    let text = is_text.then(|| decode(value)).flatten();
                    (text.unwrap_or_else(|| value.to_owned()), next)
                }
            };
            // The first one counts: nothing later in a message may replace it.
            fields.entry(key.to_owned()).or_insert(value);
            rest = next;
        }
        Self(fields)
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// The refused part of a request, under its older and newer name.
    fn denied(&self) -> &str {
        self.get("denied_mask")
            .or_else(|| self.get("denied"))
            .or_else(|| self.get("mask"))
            .unwrap_or_default()
    }

    fn attempt(&self) -> Attempt {
        let operation = self.get("operation").unwrap_or_default();
        match operation {
            "capable" => self.capability(),
            "signal" => self.signal(),
            "ptrace" => self.ptrace(),
            "mount" => self.mount(),
            "umount" => self.unmount(),
            "userns_create" => {
                let allow = rule(json!({"kind": "userns", "access": "allow"}));
                Attempt::new("userns", OWN_SANDBOX).allow(allow, None)
            }
            "uring_sqpoll" => self.io_uring("sqpoll"),
            "uring_override" => self.io_uring("override_creds"),
            _ if operation.starts_with("dbus_") => self.dbus(operation),
            _ if self.get("family").is_some() => self.connection(),
            _ if self.get("class") == Some("file") || self.get("name").is_some() => self.file(),
            _ => Attempt::new(
                "other",
                format!(
                    "do something Palladium cannot explain ({})",
                    visible(operation)
                ),
            ),
        }
    }

    fn file(&self) -> Attempt {
        let name = self.get("name").unwrap_or_default();
        let denied = self.denied();
        let has = |letters: &str| denied.contains(|letter| letters.contains(letter));
        let (path, is_folder) = match name.strip_suffix('/') {
            Some(path) if !path.is_empty() => (path, true),
            _ => (name, false),
        };
        let shown = visible(path);
        let is_run = has("x");
        let title = match () {
            () if is_run => format!("run {shown}"),
            () if has("c") => format!("create {shown}"),
            () if has("d") => format!("delete {shown}"),
            () if has("wa") => format!("change {shown}"),
            () if has("m") => format!("load code from {shown}"),
            () if has("l") => format!("make a link to {shown}"),
            () if has("r") && is_folder => format!("see what is in {shown}"),
            () if has("r") => format!("open {shown}"),
            () => format!("lock {shown}"),
        };
        let is_program = is_run || has("m");
        let kind = if is_program { "execute" } else { "file" };
        let attempt = Attempt::new(kind, title);
        if !path.starts_with('/') || path == "/" {
            return attempt.because(NO_PATH);
        }
        if is_moving(path) {
            return attempt.because(MOVING_PATH);
        }
        if is_program {
            let run = rule(json!({"kind": "execute", "path": path, "transition": "inherit"}));
            return attempt.allow(run, None);
        }
        if has("l") {
            return attempt;
        }
        // Only a rule for reading and writing also allows locks.
        let access = if has("wacdk") {
            PathAccess::Write
        } else {
            PathAccess::Read
        };
        let on = |path: &str| PathRule {
            path: path.to_owned(),
            access,
            owner: false,
            protect_location: false,
        };
        let is_private = is_private(path);
        let is_shareable = |folder: &str| !is_private && is_shareable(folder);
        let (exact, wider) = if is_folder {
            let tree = is_shareable(path).then(|| Rule::Folder(on(path)));
            (Rule::Directory(on(path)), tree)
        } else {
            let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
            let children = is_shareable(folder).then(|| Rule::Children(on(folder)));
            (Rule::File(on(path)), children)
        };
        let attempt = attempt.allow(Some(exact), wider);
        if is_private && attempt.exact.is_some() {
            return attempt.because(SECRETS);
        }
        attempt
    }

    fn connection(&self) -> Attempt {
        let family = self.get("family").unwrap_or_default();
        if family == "unix" {
            return self.unix();
        }
        let transport = self.get("sock_type").and_then(word);
        let Some(family) = word(family) else {
            return Attempt::new("network", format!("use a {} connection", visible(family)));
        };
        let allow = |family, transport| {
            Rule::Network(Network {
                family,
                transport,
                access: Access::Allow,
            })
        };
        // An app that needs one kind of connection soon needs the others, such as for names.
        Attempt {
            exact: Some(allow(Some(family), transport)),
            rules: vec![allow(None, None)],
            note: None,
            ..Attempt::new("network", "use the internet or your network")
        }
    }

    fn unix(&self) -> Attempt {
        let (action, title, address) = match self.get("peer_addr").and_then(abstract_name) {
            Some(name) => ("connect", "connect to", Some(name)),
            None => ("listen", "offer", self.get("addr").and_then(abstract_name)),
        };
        let Some(name) = address else {
            return Attempt::new("unix", "talk to another program directly")
                .because(UNNAMED_SOCKET);
        };
        let title = format!("{title} the local connection {}", visible(name));
        let allow = json!({"kind": "unix", "action": action, "name": name});
        Attempt::new("unix", title).allow(rule(allow), None)
    }

    fn capability(&self) -> Attempt {
        let name = self.get("capname").unwrap_or_default();
        let title = format!("use the administrator privilege {}", visible(name));
        let allow = json!({"kind": "capability", "name": name, "access": "allow"});
        Attempt::new("capability", title).allow(rule(allow), None)
    }

    fn signal(&self) -> Attempt {
        let action = self.denied();
        let (signal, peer) = (
            self.get("signal").unwrap_or_default(),
            self.get("peer").unwrap_or_default(),
        );
        let title = if action == "receive" {
            format!(
                "receive the signal {} from {}",
                visible(signal),
                visible(peer)
            )
        } else {
            format!("send the signal {} to {}", visible(signal), visible(peer))
        };
        let allow = json!({"kind": "signal", "action": action, "signal": signal, "peer": peer, "access": "allow"});
        Attempt::new("signal", title).allow(rule(allow), None)
    }

    fn ptrace(&self) -> Attempt {
        let action = self.denied();
        let peer = self.get("peer").unwrap_or_default();
        let shown = visible(peer);
        let title = match action {
            "trace" => format!("control programs of {shown}"),
            "readby" => format!("be looked into by {shown}"),
            "tracedby" => format!("be controlled by {shown}"),
            _ => format!("look into programs of {shown}"),
        };
        let allow = json!({"kind": "ptrace", "action": action, "peer": peer, "access": "allow"});
        Attempt::new("ptrace", title).allow(rule(allow), None)
    }

    fn dbus(&self, operation: &str) -> Attempt {
        let bus = self.get("bus").unwrap_or_default();
        let name = self.get("name").unwrap_or_default();
        let shown = visible(name);
        if operation == "dbus_bind" {
            let own = json!({"kind": "dbus", "bus": bus, "action": "own", "name": name, "access": "allow"});
            return Attempt::new("dbus", format!("offer the desktop service {shown}"))
                .allow(rule(own), None);
        }
        if self.denied() == "receive" {
            let interface = self.get("interface").unwrap_or_default();
            let receive = json!({"kind": "dbus", "bus": bus, "action": "receive", "interface": interface, "access": "allow"});
            let title = format!("hear from the desktop service {}", visible(interface));
            return Attempt::new("dbus", title).allow(rule(receive), None);
        }
        let call =
            json!({"kind": "dbus", "bus": bus, "action": "call", "name": name, "access": "allow"});
        Attempt::new("dbus", format!("use the desktop service {shown}")).allow(rule(call), None)
    }

    fn mount(&self) -> Attempt {
        let text = |key| self.get(key).unwrap_or_default().trim_end_matches('/');
        let (source, target) = (text("srcname"), text("name"));
        let title = format!("attach {} at {}", visible(source), visible(target));
        let allow = if self.get("flags").is_some_and(|flags| flags == "rw, bind") {
            json!({"kind": "bind", "source": source, "target": target, "access": "allow"})
        } else if self.get("flags").is_none_or(|flags| flags == "rw") {
            json!({"kind": "mount", "filesystem": self.get("fstype"), "source": source, "target": target, "access": "allow"})
        } else {
            Value::Null
        };
        Attempt::new("mount", title).allow(rule(allow), None)
    }

    fn unmount(&self) -> Attempt {
        let target = self.get("name").unwrap_or_default().trim_end_matches('/');
        let allow = json!({"kind": "unmount", "target": target, "access": "allow"});
        Attempt::new("unmount", format!("detach {}", visible(target))).allow(rule(allow), None)
    }

    fn io_uring(&self, action: &str) -> Attempt {
        let allow = json!({"kind": "io_uring", "action": action, "access": "allow"});
        let title = "use a special option for fast input and output";
        Attempt::new("io_uring", title).allow(rule(allow), None)
    }
}

/// Builds a rule from words of the log. Nothing when a word is one that Palladium has no rule for.
fn rule(value: Value) -> Option<Rule> {
    serde_json::from_value(value).ok()
}

fn word<Word: DeserializeOwned>(text: &str) -> Option<Word> {
    serde_json::from_value(text.into()).ok()
}

fn abstract_name(address: &str) -> Option<&str> {
    address.strip_prefix('@')
}

/// Text written as hexadecimal digits.
fn decode(value: &str) -> Option<String> {
    let bytes = value
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    (!bytes.is_empty() && value.len().is_multiple_of(2))
        .then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// Text from the log with a mark in place of letters that hide or reorder what is around them.
fn visible(text: &str) -> String {
    text.replace(is_hidden, "\u{fffd}")
}

/// Whether the path holds the number of a process.
fn is_moving(path: &str) -> bool {
    path.strip_prefix("/proc/")
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The part of a path below a person's home folder.
fn below_home(path: &str) -> Option<&str> {
    path.strip_prefix("/home/")?
        .split_once('/')
        .map(|(_, rest)| rest)
}

fn is_private(path: &str) -> bool {
    below_home(path).is_some_and(|rest| {
        PRIVATE.iter().any(|folder| {
            rest.strip_prefix(folder)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    })
}

/// Whether sharing all of `folder` stays about one thing: not a home folder, a system folder or
/// the place where every app keeps its settings.
fn is_shareable(folder: &str) -> bool {
    let is_below = |root: &&str| {
        folder
            .strip_prefix(*root)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    if !SHARED_ROOTS.iter().any(is_below) {
        return false;
    }
    if !folder.starts_with("/home/") {
        return true;
    }
    below_home(folder).is_some_and(|rest| {
        let needed = match rest.split('/').next() {
            Some(".local" | ".var") => 3,
            Some(name) if name.starts_with('.') => 2,
            _ => 1,
        };
        rest.split('/').count() >= needed
    })
}
