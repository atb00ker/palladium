//! Version 2 of the local firewall protocol. Unversioned requests use the legacy contract.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contract::{ActivityFilter, ActivitySettings, RuleBackup};
use crate::image_policy::ImagePolicyDocument;
use crate::policy::{PolicyDocument, PolicyVersion};
use crate::rules::{Mode, Rules};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
struct Version;

impl TryFrom<u8> for Version {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value == 2 {
            Ok(Self)
        } else {
            Err("unsupported local firewall API version")
        }
    }
}

impl From<Version> for u8 {
    fn from(_: Version) -> Self {
        2
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachePolicy {
    pub enabled: bool,
    pub status_ttl_seconds: u64,
    pub rules_ttl_seconds: u64,
    pub activity_ttl_seconds: u64,
    pub max_memory_mb: u64,
    pub generation: String,
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            status_ttl_seconds: 3600,
            rules_ttl_seconds: 3600,
            activity_ttl_seconds: 3600,
            max_memory_mb: 64,
            generation: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Grant {
    #[serde(rename = "status.read")]
    StatusRead,
    #[serde(rename = "policy.read")]
    PolicyRead,
    #[serde(rename = "destinations.read")]
    DestinationsRead,
    #[serde(rename = "policy.manage")]
    PolicyManage,
    #[serde(rename = "activity.read")]
    ActivityRead,
    #[serde(rename = "activity.manage")]
    ActivityManage,
    #[serde(rename = "lifecycle.manage")]
    LifecycleManage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadKind {
    Application,
    Container,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub kind: WorkloadKind,
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub mode: Mode,
    #[serde(default)]
    pub sites: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerRule {
    pub id: String,
    pub rule: Rule,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    version: Version,
    pub policy: PolicyDocument,
    pub containers: Vec<ContainerRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_policy: Option<ImagePolicyDocument>,
}

impl From<Rules> for Backup {
    fn from(rules: Rules) -> Self {
        Self {
            version: Version,
            policy: PolicyDocument {
                version: PolicyVersion::V1,
                apps: rules.apps,
            },
            containers: Vec::new(),
            image_policy: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Import {
    Legacy(RuleBackup),
    Versioned(Backup),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Capabilities {},
    OpenSession {},
    OpenScopedSession {
        grants: Vec<Grant>,
    },
    OpenRemoteSession {
        grants: Vec<Grant>,
    },
    CloseSession {},
    Status {},
    Workloads {},
    Rules {},
    Validate {
        target: Target,
        expected_revision: String,
        expected_incarnation: Option<String>,
        rule: Rule,
    },
    Apply {
        target: Target,
        expected_revision: String,
        expected_incarnation: Option<String>,
        rule: Rule,
    },
    ValidateReplace {
        expected_revision: String,
        backup: Import,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        container_incarnations: BTreeMap<String, String>,
    },
    Replace {
        expected_revision: String,
        backup: Import,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        container_incarnations: BTreeMap<String, String>,
    },
    Remove {
        target: Target,
        expected_revision: String,
        expected_incarnation: Option<String>,
    },
    Switch {
        on: bool,
        expected_revision: String,
    },
    Confirm {
        pending_revision: String,
    },
    Rollback {
        pending_revision: String,
    },
    Export {},
    Activity {
        #[serde(default)]
        filter: ActivityFilter,
        before: Option<String>,
        limit: Option<u16>,
    },
    ActivityChanges {
        cursor: String,
        limit: Option<u16>,
    },
    ActivitySettings {},
    SetActivity {
        settings: ActivitySettings,
    },
    ClearActivity {
        expected_generation: String,
        confirm: bool,
    },
}

impl Operation {
    pub fn required_grants(&self) -> &'static [Grant] {
        use Grant::*;
        match self {
            Self::Capabilities {}
            | Self::OpenSession {}
            | Self::OpenScopedSession { .. }
            | Self::OpenRemoteSession { .. }
            | Self::CloseSession {} => &[],
            Self::Status {} => &[StatusRead],
            Self::Workloads {} | Self::Rules {} => &[PolicyRead],
            Self::Export {} => &[PolicyRead, DestinationsRead],
            Self::ValidateReplace { .. } | Self::Replace { .. } => {
                &[PolicyRead, DestinationsRead, PolicyManage]
            }
            Self::Validate { .. }
            | Self::Apply { .. }
            | Self::Remove { .. }
            | Self::Switch { .. }
            | Self::Confirm { .. }
            | Self::Rollback { .. } => &[PolicyManage],
            Self::Activity { .. } | Self::ActivityChanges { .. } => &[ActivityRead],
            Self::ActivitySettings {} | Self::SetActivity { .. } | Self::ClearActivity { .. } => {
                &[ActivityManage]
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    version: Version,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(flatten)]
    pub operation: Operation,
}

impl From<Operation> for Request {
    fn from(operation: Operation) -> Self {
        Self {
            version: Version,
            session: None,
            operation,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidRequest,
    PermissionDenied,
    StaleRevision,
    StaleTarget,
    ChangePending,
    ConfirmationExpired,
    Unsupported,
    Unavailable,
    CursorReset,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply<T> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Error>,
}

impl<T> Reply<T> {
    pub fn success(result: T) -> Self {
        Self {
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn is_ok(&self) -> bool {
        self.ok
    }

    pub fn into_result(self) -> Result<T, Error> {
        match (self.ok, self.result, self.error) {
            (true, Some(result), None) => Ok(result),
            (false, None, Some(error)) => Err(error),
            _ => Err(Error {
                code: ErrorCode::Unavailable,
                message: "Invalid response from the firewall service.".into(),
            }),
        }
    }

    pub fn failure(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(Error {
                code,
                message: message.into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn published_requests_decode_and_round_trip() {
        let fixtures: Value =
            serde_json::from_str(include_str!("../../../../spec/firewall/local-api-v2.json"))
                .unwrap();
        for example in fixtures["examples"].as_array().unwrap() {
            let request: Request = serde_json::from_value(example["request"].clone())
                .unwrap_or_else(|error| panic!("{}: {error}", example["name"]));
            let encoded = serde_json::to_value(&request).unwrap();
            assert_eq!(encoded["version"], 2);
            assert_eq!(encoded["op"], example["request"]["op"]);
            assert_eq!(serde_json::from_value::<Request>(encoded).unwrap(), request);
        }
        let legacy = fixtures["legacy_examples"][0]["request"].clone();
        assert!(serde_json::from_value::<crate::contract::Request>(legacy.clone()).is_ok());
        assert!(serde_json::from_value::<Request>(legacy).is_err());
    }

    #[test]
    fn rejects_wrong_versions_and_fields() {
        for request in [
            json!({"version": 1, "op": "status"}),
            json!({"version": "2", "op": "status"}),
            json!({"version": 2, "op": "status", "actor": "root"}),
            json!({"version": 2, "op": "rules", "include_destinations": true}),
            json!({"version": 2, "op": "confirm"}),
            json!({"version": 2, "op": "execute", "command": "/bin/sh"}),
        ] {
            assert!(
                serde_json::from_value::<Request>(request.clone()).is_err(),
                "{request}"
            );
        }
        assert!(
            serde_json::from_str::<Request>(r#"{"version":2,"op":"status","op":"rules"}"#).is_err()
        );
    }

    #[test]
    fn policy_and_activity_permissions_are_independent() {
        assert_eq!(
            (Operation::Rules {}).required_grants(),
            &[Grant::PolicyRead]
        );
        assert_eq!(
            (Operation::Export {}).required_grants(),
            &[Grant::PolicyRead, Grant::DestinationsRead]
        );
        assert_eq!(
            Operation::Activity {
                filter: ActivityFilter::default(),
                before: None,
                limit: None,
            }
            .required_grants(),
            &[Grant::ActivityRead]
        );
        assert_eq!(
            Operation::SetActivity {
                settings: ActivitySettings::default()
            }
            .required_grants(),
            &[Grant::ActivityManage]
        );
    }
}
