//! Side-effect-free migration from confirmed, per-container backups.
use std::collections::{BTreeMap, BTreeSet};

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::contract::v2::{Backup, ContainerRule, Rule};
use crate::image_repository::{ImageRepository, full_id};
use crate::rules::parse_sites;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationInput {
    backup: Backup,
    repositories: Vec<LegacyRepository>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRepository {
    target: String,
    repository: ImageRepository,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "DocumentFields")]
pub struct ImagePolicyDocument {
    version: u8,
    image_rules: BTreeMap<ImageRepository, Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentFields {
    version: u8,
    #[serde(deserialize_with = "unique_rules")]
    image_rules: BTreeMap<ImageRepository, Rule>,
}

fn unique_rules<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<ImageRepository, Rule>, D::Error> {
    struct RulesVisitor;

    impl<'de> Visitor<'de> for RulesVisitor {
        type Value = BTreeMap<ImageRepository, Rule>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("image rules keyed by unique canonical repositories")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut input: M) -> Result<Self::Value, M::Error> {
            let mut rules = BTreeMap::new();
            while let Some((repository, rule)) = input.next_entry()? {
                if rules.insert(repository, rule).is_some() {
                    return Err(de::Error::custom("duplicate image repository rule"));
                }
            }
            Ok(rules)
        }
    }

    deserializer.deserialize_map(RulesVisitor)
}

impl Default for ImagePolicyDocument {
    fn default() -> Self {
        Self {
            version: 1,
            image_rules: BTreeMap::new(),
        }
    }
}

impl TryFrom<DocumentFields> for ImagePolicyDocument {
    type Error = &'static str;

    fn try_from(document: DocumentFields) -> Result<Self, Self::Error> {
        if document.version != 1 {
            return Err("unsupported image policy version");
        }
        for rule in document.image_rules.values() {
            parse_sites(rule.mode, &rule.sites).map_err(|_| "invalid image policy rule")?;
        }
        Ok(Self {
            version: 1,
            image_rules: document.image_rules,
        })
    }
}

impl ImagePolicyDocument {
    pub fn is_empty(&self) -> bool {
        self.image_rules.is_empty()
    }

    pub fn rules(&self) -> &BTreeMap<ImageRepository, Rule> {
        &self.image_rules
    }
}

#[derive(Serialize)]
pub struct MigrationPreview {
    candidate: ImagePolicyDocument,
    sources: BTreeMap<ImageRepository, Vec<String>>,
    conflicts: BTreeMap<ImageRepository, Vec<ContainerRule>>,
    unresolved: Vec<String>,
}

impl MigrationInput {
    pub fn preview(self) -> Result<MigrationPreview, &'static str> {
        if self
            .backup
            .image_policy
            .as_ref()
            .is_some_and(|policy| !policy.is_empty())
        {
            return Err("Review the existing image rules before migrating another legacy backup.");
        }
        self.backup
            .policy
            .validate()
            .map_err(|_| "Invalid application policy in the backup.")?;
        let mut targets = BTreeSet::new();
        for row in &self.backup.containers {
            if !full_id(&row.id) || !targets.insert(row.id.as_str()) {
                return Err("The backup has an invalid or duplicate container target.");
            }
            parse_sites(row.rule.mode, &row.rule.sites)
                .map_err(|_| "The backup has an invalid container rule.")?;
        }
        let mut repositories = BTreeMap::new();
        for binding in self.repositories {
            if !targets.contains(binding.target.as_str())
                || repositories
                    .insert(binding.target, binding.repository)
                    .is_some()
            {
                return Err("Each repository observation must match one unique backup target.");
            }
        }

        let mut groups = BTreeMap::<_, Vec<ContainerRule>>::new();
        let mut unresolved = Vec::new();
        for row in self.backup.containers {
            if let Some(repository) = repositories.remove(&row.id) {
                groups.entry(repository).or_default().push(row);
            } else {
                unresolved.push(row.id);
            }
        }
        let mut rules = BTreeMap::new();
        let mut sources = BTreeMap::new();
        let mut conflicts = BTreeMap::new();
        for (repository, mut entries) in groups {
            entries.sort_by(|left, right| left.id.cmp(&right.id));
            let rule = &entries[0].rule;
            if entries.iter().all(|entry| entry.rule == *rule) {
                rules.insert(repository.clone(), rule.clone());
                sources.insert(
                    repository,
                    entries.into_iter().map(|entry| entry.id).collect(),
                );
            } else {
                conflicts.insert(repository, entries);
            }
        }
        unresolved.sort();
        Ok(MigrationPreview {
            candidate: ImagePolicyDocument {
                version: 1,
                image_rules: rules,
            },
            sources,
            conflicts,
            unresolved,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::image_policy::{ImagePolicyDocument, MigrationInput};

    fn input(rows: &Value, bindings: Value) -> Value {
        json!({
            "backup": {"version": 2, "policy": {"apps": []}, "containers": rows},
            "repositories": bindings,
        })
    }

    #[test]
    fn previews_the_shared_migration_cases() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../../../spec/firewall/container-image-policy-cases.json"
        ))
        .unwrap();
        for scenario in fixtures["migration_cases"].as_array().unwrap() {
            let mut rows = Vec::new();
            let mut bindings = Vec::new();
            for (index, row) in scenario["legacy"].as_array().unwrap().iter().enumerate() {
                let target = format!("{:064x}", index + 1);
                rows.push(json!({"id":target,"rule":row["rule"]}));
                if let Some(repository) = row["verified_repository"].as_str() {
                    bindings.push(json!({"target":target,"repository":repository}));
                }
            }
            let request = input(&json!(rows), json!(bindings));
            let preview = serde_json::from_value::<MigrationInput>(request)
                .unwrap()
                .preview()
                .unwrap();
            let result = serde_json::to_value(preview).unwrap();
            assert_eq!(result["candidate"]["version"], 1);
            let expected = &scenario["expected"];
            match expected["state"].as_str().unwrap() {
                "review" => {
                    let repository = expected["candidate"]["repository"].as_str().unwrap();
                    assert_eq!(
                        result["candidate"]["image_rules"][repository],
                        expected["candidate"]["rule"]
                    );
                    assert_eq!(
                        result["sources"][repository].as_array().unwrap().len(),
                        rows.len()
                    );
                }
                "conflict" => {
                    assert_eq!(result["candidate"]["image_rules"], json!({}));
                    assert_eq!(result["conflicts"].as_object().unwrap().len(), 1);
                }
                "unresolved" => {
                    assert_eq!(result["candidate"]["image_rules"], json!({}));
                    assert_eq!(result["unresolved"], json!([rows[0]["id"]]));
                }
                other => panic!("Unknown fixture outcome {other}"),
            }
        }
    }

    #[test]
    fn rejects_ambiguous_inputs_before_returning_a_candidate() {
        let id = "a".repeat(64);
        let repository = "docker.io/atb00ker/palladium";
        let legacy = json!({"id":id,"rule":{"mode":"allow","sites":[]}});
        let binding = json!({"target":id,"repository":repository});
        for request in [
            input(&json!([legacy, legacy]), json!([binding])),
            input(&json!([legacy]), json!([binding, binding])),
            input(&json!([]), json!([binding])),
            input(
                &json!([{"id":id,"rule":{"mode":"allow","sites":["example.com"]}}]),
                json!([binding]),
            ),
        ] {
            assert!(
                serde_json::from_value::<MigrationInput>(request)
                    .unwrap()
                    .preview()
                    .is_err()
            );
        }
    }

    #[test]
    fn an_empty_candidate_cannot_be_imported_as_a_legacy_backup() {
        let request = input(&json!([]), json!([]));
        let preview = serde_json::from_value::<MigrationInput>(request)
            .unwrap()
            .preview()
            .unwrap();
        let output = serde_json::to_value(preview).unwrap();
        let candidate = output["candidate"].clone();
        assert_eq!(candidate, json!({"version": 1, "image_rules": {}}));
        assert!(serde_json::from_value::<crate::contract::v2::Import>(candidate).is_err());
        assert!(serde_json::from_value::<crate::contract::v2::Import>(output).is_err());
    }

    #[test]
    fn stored_documents_refuse_unknown_versions_duplicate_keys_and_invalid_rules() {
        for invalid in [
            r#"{"version":2,"image_rules":{}}"#,
            r#"{"version":1,"image_rules":{"docker.io/atb00ker/palladium":{"mode":"allow"},"docker.io/atb00ker/palladium":{"mode":"block"}}}"#,
            r#"{"version":1,"image_rules":{"docker.io/atb00ker/palladium":{"mode":"allow","sites":["example.com"]}}}"#,
        ] {
            assert!(serde_json::from_str::<ImagePolicyDocument>(invalid).is_err());
        }
    }
}
