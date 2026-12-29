//! Versioned destination policy for adapters that opt in to the shared contract.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};

use crate::rules::{App, AppRule, Mode, Networks, Policy, Reason, RuleError, domain};
use crate::verdict::{Connection, Exit, Scope, Verdict};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub enum PolicyVersion {
    #[default]
    V1,
    V2,
}

impl PolicyVersion {
    fn is_legacy(&self) -> bool {
        *self == Self::V1
    }
}

impl TryFrom<u64> for PolicyVersion {
    type Error = String;

    fn try_from(version: u64) -> Result<Self, Self::Error> {
        match version {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            _ => Err(format!("unknown policy version {version}")),
        }
    }
}

impl From<PolicyVersion> for u64 {
    fn from(version: PolicyVersion) -> Self {
        match version {
            PolicyVersion::V1 => 1,
            PolicyVersion::V2 => 2,
        }
    }
}

/// A rules document that preserves its semantics on export.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Object<DocumentFields>")]
pub struct PolicyDocument {
    #[serde(skip_serializing_if = "PolicyVersion::is_legacy")]
    pub version: PolicyVersion,
    pub apps: Vec<AppRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentFields {
    #[serde(default)]
    version: PolicyVersion,
    #[serde(default)]
    apps: Vec<Object<RuleFields>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFields {
    app: String,
    mode: Mode,
    #[serde(default)]
    sites: Vec<String>,
    #[serde(default)]
    networks: Option<Object<Networks>>,
    #[serde(default)]
    skip_exit: bool,
}

impl From<Object<DocumentFields>> for PolicyDocument {
    fn from(Object(fields): Object<DocumentFields>) -> Self {
        Self {
            version: fields.version,
            apps: fields
                .apps
                .into_iter()
                .map(|Object(rule)| AppRule {
                    app: rule.app,
                    mode: rule.mode,
                    sites: rule.sites,
                    networks: rule.networks.map(|Object(networks)| networks),
                    skip_exit: rule.skip_exit,
                })
                .collect(),
        }
    }
}

struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

impl PolicyDocument {
    pub fn validate(&self) -> Result<VersionedPolicy, RuleError> {
        Ok(VersionedPolicy {
            version: self.version,
            policy: Policy::from_rules(&self.apps)?,
        })
    }
}

/// A validated copy for evaluation. Constructing it leaves the active rules untouched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionedPolicy {
    version: PolicyVersion,
    policy: Policy,
}

impl VersionedPolicy {
    pub fn version(&self) -> PolicyVersion {
        self.version
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn verdict(&self, connection: &Connection) -> Decision {
        let app = connection
            .app
            .as_deref()
            .filter(|_| self.version == PolicyVersion::V2 || connection.path == Scope::Internet)
            .and_then(|app| self.policy.find(app))
            .map(|(_, app)| app);
        self.verdict_for(app, connection)
    }

    /// Evaluate a rule selected by the adapter. An unmatched workload or an explicitly
    /// disabled firewall has no applicable rule.
    pub fn verdict_for(&self, app: Option<&App>, connection: &Connection) -> Decision {
        if self.version == PolicyVersion::V1 {
            return Decision {
                verdict: self.policy.verdict_for(app, connection),
                destination_match: None,
            };
        }
        let exit = match connection.path {
            Scope::Internet if app.is_some_and(|app| app.skip_exit) => Exit::Skip,
            Scope::Internet => Exit::Use,
            _ => Exit::None,
        };
        let (reason, destination_match) = app.map_or((None, None), |app| decide(app, connection));
        Decision {
            verdict: Verdict {
                allow: reason.is_none(),
                reason,
                exit,
            },
            destination_match,
        }
    }

    /// Compare the current and proposed policy for a representative flow without activating either.
    pub fn preview(&self, candidate: &Self, connection: &Connection) -> Preview {
        Preview {
            before: self.verdict(connection),
            after: candidate.verdict(connection),
        }
    }
}

fn decide(app: &App, connection: &Connection) -> (Option<Reason>, Option<DestinationMatch>) {
    if !app.allows_medium(connection.network) {
        return (Some(Reason::Network), None);
    }
    match app.mode {
        Mode::Allow => (None, None),
        Mode::Block => (Some(Reason::App), None),
        Mode::Limit | Mode::Except => {
            let matched = match_destination(app, connection);
            let reason = match (app.mode, matched) {
                (Mode::Limit, DestinationMatch::Listed) => None,
                (Mode::Limit, _) => Some(Reason::Sites),
                (Mode::Except, DestinationMatch::Listed) => Some(Reason::Except),
                _ => None,
            };
            (reason, Some(matched))
        }
    }
}

fn match_destination(app: &App, connection: &Connection) -> DestinationMatch {
    if app.lists_address(connection.destination) {
        return DestinationMatch::Listed;
    }
    if app.domains.is_empty() {
        return DestinationMatch::Unmatched;
    }
    match connection.domain.as_deref().and_then(domain) {
        Some(name) if app.lists(&name) => DestinationMatch::Listed,
        Some(_) => DestinationMatch::Unmatched,
        None => DestinationMatch::Unresolved,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DestinationMatch {
    Listed,
    Unmatched,
    /// An address missed and the flow has no usable peer name for the domain entries.
    Unresolved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    #[serde(flatten)]
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_match: Option<DestinationMatch>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preview {
    pub before: Decision,
    pub after: Decision,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;

    #[derive(Deserialize)]
    struct Case {
        name: String,
        connection: Connection,
        expect: Decision,
        #[serde(default)]
        disabled: bool,
    }

    #[derive(Deserialize)]
    struct MigrationCase {
        name: String,
        connection: Connection,
        legacy: Decision,
        candidate: Decision,
        retained: Decision,
    }

    #[derive(Deserialize)]
    struct Migration {
        legacy: PolicyDocument,
        retained: PolicyDocument,
        cases: Vec<MigrationCase>,
    }

    #[derive(Deserialize)]
    struct Vectors {
        rules: PolicyDocument,
        cases: Vec<Case>,
        migration: Migration,
        invalid_documents: Vec<String>,
    }

    #[test]
    fn shared_destination_policy() {
        let vectors: Vectors =
            serde_json::from_str(include_str!("../../../spec/firewall/policy-v2.json"))
                .expect("shared vectors");
        let policy = vectors.rules.validate().expect("valid v2 rules");
        assert_eq!(policy.version(), PolicyVersion::V2);
        assert!(!vectors.cases.is_empty());
        for case in vectors.cases {
            let actual = if case.disabled {
                policy.verdict_for(None, &case.connection)
            } else {
                policy.verdict(&case.connection)
            };
            assert_eq!(actual, case.expect, "{}", case.name);
            if case.disabled {
                assert!(
                    !policy.verdict(&case.connection).verdict.allow,
                    "{}",
                    case.name
                );
            }
        }

        assert!(!vectors.invalid_documents.is_empty());
        for document in vectors.invalid_documents {
            assert!(
                !serde_json::from_str::<PolicyDocument>(&document)
                    .is_ok_and(|rules| rules.validate().is_ok()),
                "accepted invalid document {document}"
            );
        }

        verify_migration(vectors.migration);
    }

    fn verify_migration(migration: Migration) {
        assert_eq!(migration.legacy.version, PolicyVersion::V1);
        let legacy = migration.legacy.validate().expect("valid legacy rules");
        let candidate_document = PolicyDocument {
            version: PolicyVersion::V2,
            ..migration.legacy.clone()
        };
        let candidate_json = serde_json::to_string(&candidate_document).expect("v2 export");
        assert!(serde_json::from_str::<Rules>(&candidate_json).is_err());
        let candidate_import: PolicyDocument =
            serde_json::from_str(&candidate_json).expect("v2 import");
        assert_eq!(candidate_import, candidate_document);
        let candidate = candidate_import.validate().expect("valid candidate");
        let retained = migration
            .retained
            .validate()
            .expect("valid edited candidate");

        let backup = serde_json::to_string(&migration.legacy).expect("legacy backup");
        let legacy_import: Rules = serde_json::from_str(&backup).expect("old import");
        assert_eq!(legacy_import.apps, migration.legacy.apps);
        let rollback_document: PolicyDocument = serde_json::from_str(&backup).expect("rollback");
        assert_eq!(rollback_document, migration.legacy);
        let rollback = rollback_document.validate().expect("valid rollback");

        let v1_document: PolicyDocument =
            serde_json::from_str(r#"{"version":1,"apps":[]}"#).expect("explicit v1");
        assert_eq!(v1_document.version, PolicyVersion::V1);
        assert!(!migration.cases.is_empty());
        for case in migration.cases {
            assert_eq!(
                legacy.preview(&candidate, &case.connection),
                Preview {
                    before: case.legacy,
                    after: case.candidate
                },
                "{}",
                case.name
            );
            assert_eq!(
                legacy.preview(&retained, &case.connection),
                Preview {
                    before: case.legacy,
                    after: case.retained
                },
                "{} with explicit grants",
                case.name
            );
            assert_eq!(
                rollback.verdict(&case.connection),
                case.legacy,
                "{} rollback",
                case.name
            );
        }
    }
}
