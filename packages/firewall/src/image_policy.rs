//! Side-effect-free migration from confirmed, per-container backups.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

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

#[derive(Serialize)]
pub struct ImagePolicyDocument {
    version: u8,
    image_rules: BTreeMap<ImageRepository, Rule>,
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

    use crate::image_policy::MigrationInput;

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
}
