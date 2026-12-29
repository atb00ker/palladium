use std::collections::BTreeSet;

use palladium_firewall::contract::v2::{self, ErrorCode, Grant, Operation};
use serde_json::{Value, json};

use crate::state::{Enforcer, State};

pub fn serve<E: Enforcer>(
    state: &mut State<E>,
    scopes: &BTreeSet<Grant>,
    generation: u64,
    operation: Operation,
) -> v2::Reply<Value> {
    if !operation
        .required_grants()
        .iter()
        .all(|grant| scopes.contains(grant))
    {
        return v2::Reply::failure(
            ErrorCode::PermissionDenied,
            "The caller lacks the grants required for this operation.",
        );
    }

    state.expire();
    let result = match operation {
        Operation::Capabilities {} => {
            let mut revisions = json!({});
            if scopes.contains(&Grant::PolicyRead) {
                revisions["rules_revision"] = json!(state.rules_revision());
            }
            if scopes.contains(&Grant::StatusRead) {
                revisions["status_revision"] = json!(state.status_revision());
            }
            let operations = [
                ("capabilities", Operation::Capabilities {}),
                ("status", Operation::Status {}),
                ("rules", Operation::Rules {}),
            ]
            .into_iter()
            .filter_map(|(name, operation)| {
                operation
                    .required_grants()
                    .iter()
                    .all(|grant| scopes.contains(grant))
                    .then_some(name)
            })
            .collect::<Vec<_>>();
            json!({
                "version": 2,
                "device": state.api_device(),
                "permissions": scopes,
                "grant_generation": format!("{}:grants:{generation}", state.api_epoch()),
                "workload_kinds": ["application"],
                "policy_versions": [1],
                "operations": operations,
                "revisions": revisions,
                "cache": {
                    "enabled": false,
                    "status_ttl_seconds": 0,
                    "rules_ttl_seconds": 0,
                    "activity_ttl_seconds": 0,
                    "max_memory_mb": 0,
                    "generation": state.api_epoch(),
                }
            })
        }
        Operation::Status {} => state.api_status(),
        Operation::Rules {} => state.api_rules(scopes.contains(&Grant::DestinationsRead)),
        _ => {
            return v2::Reply::failure(
                ErrorCode::Unsupported,
                "This operation is unavailable on the current service.",
            );
        }
    };
    v2::Reply::success(result)
}
