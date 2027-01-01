//! Single handwritten statements whose operands can remain exactly as written.

use std::sync::LazyLock;

use regex::Regex;
use serde::de::value::{Error, StrDeserializer};
use serde::{Deserialize, Serialize};

use crate::rule::{Access, Mount, Ptrace, Rule, Signal, Unmount, render};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Statement {
    pub access: Access,
    pub title: String,
    #[serde(skip)]
    verification: StatementVerification,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementVerification {
    Typed(Rule),
    AllSockets,
    PivotRoot,
}

static SIGNAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^signal (send|receive)(?: set=\(([a-z0-9]+)\))? peer="([^"]+)",$"#).unwrap()
});
static PTRACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^ptrace (read|trace|readby|tracedby) peer="([^"]+)",$"#).unwrap()
});
static MOUNT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^mount fstype=([a-zA-Z0-9_.-]+) "([^"]+)" -> "([^"]+)/",$"#).unwrap()
});
static UNMOUNT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^umount "([^"]+)/",$"#).unwrap());

fn word<'a, T: Deserialize<'a>>(value: &'a str) -> Option<T> {
    T::deserialize(StrDeserializer::<Error>::new(value)).ok()
}

impl Statement {
    pub(super) fn parse(code: &str) -> Option<Self> {
        let (access, body) = code
            .strip_prefix("audit deny ")
            .map_or((Access::Allow, code), |body| (Access::Block, body));
        let literal = match body {
            "network," => Some((
                "Networking across all socket families",
                StatementVerification::AllSockets,
            )),
            "pivot_root," => Some((
                "Change the root filesystem",
                StatementVerification::PivotRoot,
            )),
            _ => None,
        };
        if let Some((title, verification)) = literal {
            return Some(Self {
                access,
                title: title.into(),
                verification,
            });
        }
        let (title, rule) = if let Some(parts) = SIGNAL.captures(body) {
            let signal = match parts.get(2) {
                Some(name) => Some(word(name.as_str())?),
                None => None,
            };
            let name = parts.get(2).map_or_else(
                || "any signal".to_owned(),
                |name| {
                    let token = name.as_str();
                    if token == "stp" {
                        "SIGTSTP".into()
                    } else {
                        format!("SIG{}", token.to_ascii_uppercase())
                    }
                },
            );
            let title = if &parts[1] == "send" {
                format!("Send {name} to {}", &parts[3])
            } else {
                format!("Receive {name} from {}", &parts[3])
            };
            (
                title,
                Rule::Signal(Signal {
                    action: word(&parts[1])?,
                    signal,
                    peer: parts[3].into(),
                    access,
                }),
            )
        } else if let Some(parts) = PTRACE.captures(body) {
            let title = match &parts[1] {
                "read" => format!("Inspect processes of {}", &parts[2]),
                "trace" => format!("Control processes of {}", &parts[2]),
                "readby" => format!("Process inspection by {}", &parts[2]),
                _ => format!("Process control by {}", &parts[2]),
            };
            (
                title,
                Rule::Ptrace(Ptrace {
                    action: word(&parts[1])?,
                    peer: parts[2].into(),
                    access,
                }),
            )
        } else if let Some(parts) = MOUNT.captures(body) {
            (
                format!("Mount {} ({}) at {}/", &parts[2], &parts[1], &parts[3]),
                Rule::Mount(Mount {
                    filesystem: parts[1].into(),
                    source: parts[2].into(),
                    target: parts[3].into(),
                    access,
                }),
            )
        } else {
            let parts = UNMOUNT.captures(body)?;
            (
                format!("Unmount {}/", &parts[1]),
                Rule::Unmount(Unmount {
                    target: parts[1].into(),
                    access,
                }),
            )
        };
        // Require the typed renderer to reproduce the original operands and their scope.
        // In particular, adding or dropping a directory slash can change the match.
        let rendered = render(std::slice::from_ref(&rule)).ok()?;
        (rendered.strip_suffix('\n') == Some(code)).then_some(Self {
            access,
            title,
            verification: StatementVerification::Typed(rule),
        })
    }

    pub(super) fn with_access(&self, access: Access) -> Self {
        Self {
            access,
            title: self.title.clone(),
            verification: self.verification(access),
        }
    }

    pub fn verification(&self, access: Access) -> StatementVerification {
        let mut verification = self.verification.clone();
        if let StatementVerification::Typed(rule) = &mut verification {
            match rule {
                Rule::Signal(rule) => rule.access = access,
                Rule::Ptrace(rule) => rule.access = access,
                Rule::Mount(rule) => rule.access = access,
                Rule::Unmount(rule) => rule.access = access,
                _ => unreachable!("only recognized statements have a typed representation"),
            }
        }
        verification
    }
}
