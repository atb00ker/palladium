//! Typed JSON messages for the local firewall service.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::rules::{AppRule, Reason, Rules};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub app: String,
    pub destination: IpAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub reason: Reason,
    pub count: u64,
    /// Unix seconds.
    pub first: u64,
    pub last: u64,
}

/// Requests larger than this are refused.
pub const MAX_REQUEST: u64 = 1 << 20;

/// The user-portable document. Activity and platform-specific runtime state stay on the device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleBackup {
    pub version: u32,
    pub rules: Rules,
}

impl RuleBackup {
    pub const VERSION: u32 = 1;

    pub fn restore(self) -> Result<Rules, String> {
        if self.version != Self::VERSION {
            return Err(format!(
                "Unsupported firewall backup version {}.",
                self.version
            ));
        }
        self.rules.validate().map_err(|error| error.to_string())?;
        Ok(self.rules)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    Rules,
    /// Replaces the whole document.
    Replace {
        rules: Rules,
    },
    /// Turns the firewall on or off; off keeps the rules.
    Switch {
        on: bool,
    },
    /// Adds or replaces one app's rule.
    Put {
        rule: AppRule,
    },
    /// Removes one app's rule, so the app is allowed again.
    Remove {
        app: String,
    },
    /// Keeps a change made from a remote session.
    Confirm,
    Activity,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    pub fn success(result: impl Serialize) -> Self {
        Self {
            ok: true,
            result: serde_json::to_value(result).ok(),
            error: None,
        }
    }

    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(error.into()),
        }
    }
}

/// What stands in for a damaged rule document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Damage {
    /// The copy of the last good rules.
    Copy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Whether the member has the firewall on.
    pub on: bool,
    /// Whether the system holds the rules.
    pub enforcing: bool,
    pub apps: usize,
    /// Cgroups the helper has matched to a rule or found to be no app; on Windows the programs
    /// that have a rule.
    pub cgroups: usize,
    /// The rule document could not be read, until a saved change repairs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub damaged: Option<Damage>,
    /// Seconds left to confirm a change made from a remote session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changed {
    /// Seconds left to confirm, when the change came from a remote session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<u64>,
}

pub type Activity = Vec<ActivityEntry>;
