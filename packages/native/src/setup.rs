//! What has to be in place before rules have an effect. Palladium only looks: a person makes any
//! change to the boot or service settings.

use std::fs;
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::System;

const SERVICE: &str = "apparmor.service";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// AppArmor runs in the kernel.
    Kernel,
    /// The tools and the folder of rules are installed.
    Tools,
    /// The rules load again when the machine starts.
    Service,
    /// Palladium can ask for authorization.
    Helper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Check {
    pub step: Step,
    pub is_done: bool,
}

/// Distributions that share their commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Debian,
    Arch,
    Suse,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Setup {
    /// In the order to go through them. Steps that cannot be checked here are left out.
    pub checks: Vec<Check>,
    pub family: Family,
    /// Whether this machine uses SELinux, which takes the place of AppArmor.
    pub has_selinux: bool,
}

impl System {
    pub fn setup(&self) -> Setup {
        let has_tools =
            self.profiles.is_dir() && self.parsers.iter().any(|parser| parser.is_file());
        let checks = [
            (Step::Kernel, Some(self.is_enabled())),
            (Step::Tools, Some(has_tools)),
            (Step::Service, self.is_service_enabled()),
            (Step::Helper, Some(self.can_authorize())),
        ];
        let modules = fs::read_to_string(self.security.with_file_name("lsm")).unwrap_or_default();
        Setup {
            checks: checks
                .into_iter()
                .filter_map(|(step, is_done)| is_done.map(|is_done| Check { step, is_done }))
                .collect(),
            family: self.family(),
            has_selinux: modules.trim().split(',').any(|module| module == "selinux"),
        }
    }

    /// Nothing without systemd or without this service, where something else loads the rules.
    fn is_service_enabled(&self) -> Option<bool> {
        let output = Command::new(&self.service_query)
            .args(["is-enabled", SERVICE])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        match String::from_utf8_lossy(&output.stdout).trim() {
            "disabled" | "masked" | "masked-runtime" | "enabled-runtime" => Some(false),
            "" | "not-found" => None,
            _ => Some(true),
        }
    }

    fn family(&self) -> Family {
        let release = fs::read_to_string(&self.release).unwrap_or_default();
        let names: Vec<&str> = release
            .lines()
            .filter_map(|line| line.strip_prefix("ID=").or(line.strip_prefix("ID_LIKE=")))
            .flat_map(|value| value.trim_matches(['"', '\'']).split(' '))
            .collect();
        for (name, family) in [
            ("debian", Family::Debian),
            ("arch", Family::Arch),
            ("suse", Family::Suse),
            ("opensuse", Family::Suse),
        ] {
            if names.contains(&name) {
                return family;
            }
        }
        Family::Other
    }
}
