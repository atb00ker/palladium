//! What the running kernel says it can enforce, by the files under
//! `/sys/kernel/security/apparmor/features`.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::Refusal;
use crate::rule::{Family, PtraceAction, Rule};

/// Each feature file by its relative path, with the words in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Features(BTreeMap<String, Vec<String>>);

/// One kind of access and whether the kernel mediates it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub category: &'static str,
    pub is_supported: bool,
}

/// Socket mediation moved between folders as its interface was revised.
const NETWORK_FOLDERS: [&str; 3] = ["network_v9", "network_v8", "network"];

impl Features {
    pub fn insert(&mut self, path: &str, content: &str) {
        let words = content.split_whitespace().map(str::to_owned).collect();
        self.0.insert(path.to_owned(), words);
    }

    pub fn coverage(&self) -> Vec<Coverage> {
        [
            ("files", self.has("file/mask", "read")),
            ("execution", self.has("file/mask", "exec")),
            (
                "network sockets",
                self.has_family("inet") && self.has_family("inet6"),
            ),
            ("abstract unix sockets", self.has_unix()),
            ("dbus", self.has("dbus/mask", "send")),
            ("signals", self.has("signal/mask", "term")),
            ("ptrace", self.has("ptrace/mask", "trace")),
            ("capabilities", self.has("caps/mask", "sys_admin")),
            ("mounts", self.has("mount/mask", "mount")),
            (
                "user namespaces",
                self.has("namespaces/mask", "userns_create"),
            ),
            ("io_uring", self.has("io_uring/mask", "sqpoll")),
            ("resource limits", self.has("rlimit/mask", "nofile")),
        ]
        .map(|(category, is_supported)| Coverage {
            category,
            is_supported,
        })
        .into()
    }

    /// Refuses rules this kernel would load without enforcing.
    pub fn check(&self, rules: &[Rule]) -> Result<(), Refusal> {
        for rule in rules {
            if let Some(missing) = self.missing(rule) {
                return Err(Refusal::new(format!(
                    "This kernel does not enforce {missing} rules."
                )));
            }
        }
        Ok(())
    }

    pub fn check_pivot_root(&self) -> Result<(), Refusal> {
        if self.has("mount/mask", "pivot_root") {
            Ok(())
        } else {
            Err(Refusal::new(
                "This kernel does not enforce changes to the root filesystem.",
            ))
        }
    }

    fn missing(&self, rule: &Rule) -> Option<&'static str> {
        let (is_supported, name) = match rule {
            // The loaded enforcing profile already shows that the kernel mediates files.
            Rule::File(path)
            | Rule::Directory(path)
            | Rule::Children(path)
            | Rule::Folder(path)
                if path.protect_location =>
            {
                (self.has("mount/mask", "mount"), "mount")
            }
            Rule::File(_)
            | Rule::Directory(_)
            | Rule::Children(_)
            | Rule::Folder(_)
            | Rule::Execute(_)
            | Rule::Abstraction(_)
            | Rule::Set(_) => (true, "file"),
            Rule::Network(rule) => {
                let is_supported = match rule.family {
                    Some(family) => self.has_family(family.word()),
                    None => [Family::Ipv4, Family::Ipv6]
                        .into_iter()
                        .all(|family| self.has_family(family.word())),
                };
                (is_supported, "IPv4 and IPv6 socket")
            }
            Rule::Unix(_) => (self.has_unix(), "abstract Unix socket"),
            Rule::Dbus(_) => (self.has("dbus/mask", "send"), "D-Bus"),
            Rule::Signal(rule) => {
                let signal = rule.signal.map_or("term", |signal| signal.word());
                (self.has("signal/mask", signal), "signal")
            }
            Rule::Ptrace(rule) => {
                let action = match rule.action {
                    PtraceAction::Read | PtraceAction::ReadBy => "read",
                    PtraceAction::Trace | PtraceAction::TracedBy => "trace",
                };
                (self.has("ptrace/mask", action), "process inspection")
            }
            Rule::Capability(rule) => (self.has("caps/mask", rule.name.word()), "such capability"),
            Rule::Mount(_) | Rule::Bind(_) => (self.has("mount/mask", "mount"), "mount"),
            Rule::Unmount(_) => (self.has("mount/mask", "umount"), "unmount"),
            Rule::Userns(_) => (
                self.has("namespaces/mask", "userns_create"),
                "user namespace",
            ),
            Rule::IoUring(rule) => (self.has("io_uring/mask", rule.action.word()), "io_uring"),
            Rule::Limit(rule) => (
                self.has("rlimit/mask", rule.resource.word()),
                "resource limit",
            ),
        };
        (!is_supported).then_some(name)
    }

    fn has(&self, path: &str, word: &str) -> bool {
        self.0
            .get(path)
            .is_some_and(|words| words.iter().any(|item| item == word))
    }

    fn has_family(&self, family: &str) -> bool {
        NETWORK_FOLDERS
            .iter()
            .any(|folder| self.has(&format!("{folder}/af_mask"), family))
    }

    fn has_unix(&self) -> bool {
        NETWORK_FOLDERS
            .iter()
            .any(|folder| self.has(&format!("{folder}/af_unix"), "yes"))
    }
}
