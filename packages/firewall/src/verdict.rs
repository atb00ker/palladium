//! What the rules decide for one connection. nftables on Linux, the Windows Filtering Platform and
//! the packet filter on Android all have to decide the same; the shared test vectors check it.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::rules::{App, Mode, Network, Policy, Reason, same_app};

impl Network {
    pub fn contains(&self, address: IpAddr) -> bool {
        address.is_ipv4() == self.is_ipv4() && Self::new(address, self.prefix) == *self
    }
}

impl Policy {
    pub fn find(&self, app: &str) -> Option<(usize, &App)> {
        self.apps
            .iter()
            .enumerate()
            .find(|(_, rule)| same_app(&rule.app, app))
    }

    /// The rule for a process: its application IDs first, then the executable path.
    pub fn lookup(&self, app_ids: &[String], executable: Option<&str>) -> Option<(usize, &App)> {
        app_ids
            .iter()
            .find_map(|app| self.find(app))
            .or_else(|| executable.and_then(|path| self.find(path)))
    }

    pub fn verdict(&self, connection: &Connection) -> Verdict {
        self.verdict_for(
            connection
                .app
                .as_deref()
                .filter(|_| connection.path == Scope::Internet)
                .and_then(|app| self.find(app))
                .map(|(_, app)| app),
            connection,
        )
    }

    pub(crate) fn verdict_for(&self, app: Option<&App>, connection: &Connection) -> Verdict {
        let allow = |exit| Verdict {
            allow: true,
            reason: None,
            exit,
        };
        if connection.path != Scope::Internet {
            return allow(Exit::None);
        }
        let Some(app) = app else {
            return allow(Exit::Use);
        };
        let exit = if app.skip_exit { Exit::Skip } else { Exit::Use };
        if !app.allows_medium(connection.network) {
            return Verdict {
                allow: false,
                reason: Some(Reason::Network),
                exit,
            };
        }
        match app.block_reason(connection.destination, connection.domain.as_deref()) {
            Some(reason) => Verdict {
                allow: false,
                reason: Some(reason),
                exit,
            },
            None => allow(exit),
        }
    }
}

impl App {
    pub(crate) fn allows_medium(&self, medium: Option<Medium>) -> bool {
        match medium {
            Some(Medium::Wifi) => self.wifi,
            Some(Medium::Mobile) => self.mobile,
            None => true,
        }
    }

    /// Evaluate the explicit address or a name observed on this connection. A DNS answer
    /// cached by address cannot identify which name a connection uses.
    pub fn block_reason(&self, destination: IpAddr, domain: Option<&str>) -> Option<Reason> {
        let listed =
            || self.lists_address(destination) || domain.is_some_and(|name| self.lists(name));
        match self.mode {
            Mode::Allow => None,
            Mode::Block => Some(Reason::App),
            Mode::Limit if !listed() => Some(Reason::Sites),
            Mode::Except if listed() => Some(Reason::Except),
            _ => None,
        }
    }

    pub fn needs_flow_name(&self, destination: IpAddr) -> bool {
        matches!(self.mode, Mode::Limit | Mode::Except)
            && !self.domains.is_empty()
            && !self.lists_address(destination)
    }

    pub(crate) fn lists_address(&self, destination: IpAddr) -> bool {
        self.networks
            .iter()
            .any(|network| network.contains(destination))
    }
}

/// One connection attempt, as the shared test vectors describe it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    /// `None` when there is no applicable workload identity.
    #[serde(default)]
    pub app: Option<String>,
    pub destination: IpAddr,
    /// A visible name from this connection, when the platform could read one.
    #[serde(default)]
    pub domain: Option<String>,
    pub path: Scope,
    /// Android only.
    #[serde(default)]
    pub network: Option<Medium>,
}

/// The route to a peer. Under legacy semantics only internet routes are filtered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Internet,
    Tailnet,
    Lan,
    Dns,
    #[serde(rename = "link_local")]
    LinkLocal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Medium {
    Wifi,
    Mobile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub allow: bool,
    pub reason: Option<Reason>,
    pub exit: Exit,
}

/// Whether internet traffic uses the exit node: `none` off the internet, `skip` for Skip Exit
/// Node, `use` otherwise (it goes through the exit node when one is on).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exit {
    None,
    Use,
    Skip,
}

/// The test vectors every system shares, with a program path of this system.
#[cfg(test)]
pub fn vectors() -> String {
    let shared = include_str!("../../../spec/firewall/vectors.json");
    if cfg!(windows) {
        shared.replace("/usr/bin/curl", r"C:\\Tools\\curl.exe")
    } else {
        shared.into()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::rules::Rules;

    fn rules(json: &str) -> Rules {
        serde_json::from_str(json).expect("rule document")
    }

    #[test]
    fn executable_paths_are_apps() {
        let (curl, wget) = if cfg!(windows) {
            (r"C:\Tools\curl.exe", r"C:\Tools\wget.exe")
        } else {
            ("/usr/bin/curl", "/usr/bin/wget")
        };
        let policy = rules(&json!({"apps": [{"app": curl, "mode": "block"}]}).to_string())
            .validate()
            .expect("valid");
        assert_eq!(
            policy
                .lookup(&["org.gnome.Terminal".into()], Some(curl))
                .map(|(index, _)| index),
            Some(0)
        );
        assert!(
            policy
                .lookup(&["org.gnome.Terminal".into()], Some(wget))
                .is_none()
        );
    }

    #[test]
    fn shared_vectors() {
        #[derive(Deserialize)]
        struct Case {
            name: String,
            connection: Connection,
            expect: Verdict,
        }
        #[derive(Deserialize)]
        struct Vectors {
            rules: Rules,
            cases: Vec<Case>,
        }
        let vectors: Vectors = serde_json::from_str(&vectors()).expect("vectors");
        let policy = vectors.rules.validate().expect("valid rules");
        assert!(!vectors.cases.is_empty());
        for case in vectors.cases {
            assert_eq!(
                policy.verdict(&case.connection),
                case.expect,
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn site_modes_decide_on_the_flow_name_or_explicit_address() {
        let policy = rules(
            r#"{"apps":[
              {"app":"limited","mode":"limit","sites":["listed.test","192.0.2.9"]},
              {"app":"except","mode":"except","sites":["listed.test","192.0.2.9"]}
            ]}"#,
        )
        .validate()
        .expect("site policies");
        for (address, domain, expected) in [
            (
                "192.0.2.10",
                Some("www.listed.test".into()),
                [None, Some(Reason::Except)],
            ),
            (
                "192.0.2.10",
                Some("other.test".into()),
                [Some(Reason::Sites), None],
            ),
            ("192.0.2.10", None, [Some(Reason::Sites), None]),
            ("192.0.2.9", None, [None, Some(Reason::Except)]),
        ] {
            for (app, reason) in ["limited", "except"].into_iter().zip(expected) {
                let verdict = policy.verdict(&Connection {
                    app: Some(app.into()),
                    destination: address.parse().expect("address"),
                    domain: domain.clone(),
                    path: Scope::Internet,
                    network: None,
                });
                assert_eq!(verdict.reason, reason);
                assert_eq!(verdict.allow, reason.is_none());
            }
        }
    }
}
