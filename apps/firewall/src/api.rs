pub mod cache;
pub mod history;
pub mod inventory;

use std::collections::BTreeSet;
use std::time::Instant;

use palladium_firewall::contract::v2::{self, ErrorCode, Grant, Operation, Target, WorkloadKind};
use serde_json::{Value, json};

use crate::sessions::{Principal, Sessions};
use crate::state::{Enforcer, State};

pub struct Caller<'a> {
    pub scopes: &'a BTreeSet<Grant>,
    pub generation: u64,
    pub owner: Principal,
    pub local: bool,
    pub reauthorize: &'a dyn Fn() -> bool,
}

impl Caller<'_> {
    fn permits(&self, operation: &Operation) -> bool {
        operation
            .required_grants()
            .iter()
            .all(|grant| self.scopes.contains(grant))
    }
}

fn error(code: ErrorCode, message: impl Into<String>) -> v2::Error {
    v2::Error {
        code,
        message: message.into(),
    }
}

fn token<'a>(
    sessions: &Sessions,
    candidate: Option<&'a str>,
    owner: Principal,
) -> Result<&'a str, v2::Error> {
    candidate
        .filter(|candidate| sessions.valid_for(candidate, owner, Instant::now()))
        .ok_or_else(|| {
            error(
                ErrorCode::PermissionDenied,
                "Open an authorized local firewall session before sending this request.",
            )
        })
}

pub fn serve<E: Enforcer>(
    state: &mut State<E>,
    mut caller: Caller<'_>,
    sessions: &mut Sessions,
    request: v2::Request,
) -> v2::Reply<Value> {
    if !caller.permits(&request.operation) {
        return v2::Reply::failure(
            ErrorCode::PermissionDenied,
            "The caller lacks the grants required for this operation.",
        );
    }

    if let Some(session) = &request.session {
        if !sessions.valid_for(session, caller.owner, Instant::now()) {
            return v2::Reply::failure(
                ErrorCode::PermissionDenied,
                "The firewall session is unavailable.",
            );
        }
        caller.local &= !sessions.remote_only(session);
    }

    state.expire();
    match dispatch(state, caller, sessions, request) {
        Ok(result) => v2::Reply::success(result),
        Err(error) => v2::Reply::failure(error.code, error.message),
    }
}

fn dispatch<E: Enforcer>(
    state: &mut State<E>,
    caller: Caller<'_>,
    sessions: &mut Sessions,
    request: v2::Request,
) -> Result<Value, v2::Error> {
    let v2::Request {
        operation, session, ..
    } = request;
    let get_token = || token(sessions, session.as_deref(), caller.owner);
    let recheck = || {
        (caller.reauthorize)()
            && session
                .as_deref()
                .is_some_and(|session| sessions.valid_for(session, caller.owner, Instant::now()))
    };

    match operation {
        Operation::Capabilities {} => Ok(capabilities(state, &caller)),
        Operation::OpenSession {}
        | Operation::OpenScopedSession { .. }
        | Operation::OpenRemoteSession { .. } => {
            if session.is_some() {
                return Err(error(
                    ErrorCode::InvalidRequest,
                    "Open a session without an attached session token.",
                ));
            }
            let remote_only = matches!(operation, Operation::OpenRemoteSession { .. });
            let grants = match operation {
                Operation::OpenScopedSession { grants }
                | Operation::OpenRemoteSession { grants } => {
                    let requested: BTreeSet<_> = grants.iter().copied().collect();
                    if requested.is_empty() || requested.len() != grants.len() {
                        return Err(error(
                            ErrorCode::InvalidRequest,
                            "Provide one or more distinct local grants.",
                        ));
                    }
                    if !requested.is_subset(caller.scopes) {
                        return Err(error(
                            ErrorCode::PermissionDenied,
                            "The requested session exceeds the caller's grants.",
                        ));
                    }
                    if remote_only
                        && (requested.contains(&Grant::ActivityManage)
                            || requested.contains(&Grant::LifecycleManage))
                    {
                        return Err(error(
                            ErrorCode::InvalidRequest,
                            "Remote trial sessions support policy management and read grants.",
                        ));
                    }
                    Some(requested)
                }
                _ => None,
            };
            let session = sessions
                .open(
                    caller.owner,
                    caller.generation,
                    Instant::now(),
                    grants,
                    remote_only,
                )
                .map_err(|message| error(ErrorCode::Unavailable, message))?;
            let mut response = json!({"session": session});
            if remote_only {
                response["remote_trials"] = json!(true);
            }
            Ok(response)
        }
        Operation::CloseSession {} => {
            let session = get_token()?;
            sessions.close(session, caller.owner, Instant::now());
            state
                .revoke_trial(|candidate, owner| owner != caller.owner || candidate != session)
                .map_err(|message| error(ErrorCode::Unavailable, message))?;
            Ok(json!({"closed": true}))
        }
        Operation::Status {} => {
            let mut status = state.api_status();
            if caller.scopes.contains(&Grant::PolicyRead)
                && let Some(inventory) = state.inventory.snapshot()
            {
                status["inventory_revision"] = json!(inventory.revision());
            }
            if caller.scopes.contains(&Grant::ActivityRead) {
                status["activity_generation"] = json!(history::generation(
                    state.api_epoch(),
                    state.activity.generation()
                ));
                status["activity_sequence"] = json!(state.activity.journal_revision().to_string());
            }
            Ok(status)
        }
        Operation::Workloads {} => {
            let mut workloads = state.api_workloads();
            if let Some(inventory) = state.inventory.snapshot()
                && let Some(rows) = workloads["workloads"].as_array_mut()
            {
                rows.extend(inventory.workloads());
                workloads["inventory_revision"] = json!(inventory.revision());
            }
            Ok(workloads)
        }
        Operation::Export {} => serde_json::to_value(state.api_export())
            .map_err(|message| error(ErrorCode::Unavailable, message.to_string())),
        Operation::Rules {} => {
            Ok(state.api_rules(caller.scopes.contains(&Grant::DestinationsRead)))
        }
        Operation::Validate {
            target,
            expected_revision,
            expected_incarnation,
            rule,
        } => {
            state.check_revision(&expected_revision)?;
            if target.kind == WorkloadKind::Container {
                confirm_container(state, &target, expected_incarnation.as_deref())?;
                return match state.container_candidate(target.id, Some(rule)) {
                    Ok(_) => Ok(json!({"can_activate": true})),
                    Err(error) if error.code == ErrorCode::Unsupported => Ok(json!({
                        "can_activate": false,
                        "reason": "first_packet_unverified",
                    })),
                    Err(error) => Err(error),
                };
            }
            match state.app_candidate(target, expected_incarnation.as_deref(), Some(rule)) {
                Ok(_) => Ok(json!({"can_activate": true})),
                Err(error) if error.code == ErrorCode::Unsupported => Ok(json!({
                    "can_activate": false,
                    "reason": "container_enforcement_unavailable",
                })),
                Err(error) => Err(error),
            }
        }
        Operation::Apply {
            target,
            expected_revision,
            expected_incarnation,
            rule,
        } => {
            let token = get_token()?;
            state.check_revision(&expected_revision)?;
            if target.kind == WorkloadKind::Container {
                let binding = confirm_container(state, &target, expected_incarnation.as_deref())?;
                let candidate = state.container_candidate(target.id, Some(rule))?;
                return state.api_container_change(
                    candidate,
                    vec![binding],
                    token,
                    caller.owner,
                    caller.local,
                    recheck,
                );
            }
            let candidate =
                state.app_candidate(target, expected_incarnation.as_deref(), Some(rule))?;
            state.api_change(
                Some(candidate),
                None,
                token,
                caller.owner,
                caller.local,
                recheck,
            )
        }
        Operation::ValidateReplace {
            expected_revision,
            backup,
            container_incarnations,
        } => {
            state.check_revision(&expected_revision)?;
            let (candidate, _) = state.api_import(backup, &container_incarnations)?;
            state.replacement_preview(&candidate, &crate::system::dns_resolvers())
        }
        Operation::Replace {
            expected_revision,
            backup,
            container_incarnations,
        } => {
            let token = get_token()?;
            state.check_revision(&expected_revision)?;
            let (candidate, bindings) = state.api_import(backup, &container_incarnations)?;
            state.api_container_change(
                candidate,
                bindings,
                token,
                caller.owner,
                caller.local,
                recheck,
            )
        }
        Operation::Remove {
            target,
            expected_revision,
            expected_incarnation,
        } => {
            let token = get_token()?;
            state.check_revision(&expected_revision)?;
            if target.kind == WorkloadKind::Container {
                let view = state.inventory.snapshot().ok_or_else(|| {
                    error(
                        ErrorCode::Unavailable,
                        "A fresh local container inventory is unavailable.",
                    )
                })?;
                let binding = view.bind(&target, expected_incarnation.as_deref())?;
                let candidate = state.container_candidate(target.id, None)?;
                return state.api_container_change(
                    candidate,
                    vec![binding],
                    token,
                    caller.owner,
                    caller.local,
                    recheck,
                );
            }
            let candidate = state.app_candidate(target, expected_incarnation.as_deref(), None)?;
            state.api_change(
                Some(candidate),
                None,
                token,
                caller.owner,
                caller.local,
                recheck,
            )
        }
        Operation::Switch {
            on,
            expected_revision,
        } => {
            let token = get_token()?;
            state.check_revision(&expected_revision)?;
            state.api_change(None, Some(on), token, caller.owner, caller.local, recheck)
        }
        Operation::Confirm { pending_revision } => state.api_finish(
            &pending_revision,
            get_token()?,
            caller.owner,
            true,
            false,
            recheck,
        ),
        Operation::Rollback { pending_revision } => state.api_finish(
            &pending_revision,
            get_token()?,
            caller.owner,
            false,
            caller.local,
            recheck,
        ),
        _ => Err(error(
            ErrorCode::Unsupported,
            "This operation is unavailable on the current service.",
        )),
    }
}

fn confirm_container<E: Enforcer>(
    state: &State<E>,
    target: &Target,
    incarnation: Option<&str>,
) -> Result<inventory::Binding, v2::Error> {
    let inventory = state.inventory.snapshot().ok_or_else(|| {
        error(
            ErrorCode::Unavailable,
            "A fresh local container inventory is unavailable.",
        )
    })?;
    let Some(incarnation) = incarnation else {
        return Err(error(
            ErrorCode::StaleTarget,
            "A live container incarnation is required.",
        ));
    };
    inventory.bind(target, Some(incarnation))
}

fn capabilities<E: Enforcer>(state: &State<E>, caller: &Caller<'_>) -> Value {
    let mut revisions = json!({});
    if caller.scopes.contains(&Grant::PolicyRead) || caller.scopes.contains(&Grant::PolicyManage) {
        revisions["rules_revision"] = json!(state.rules_revision());
    }
    if caller.scopes.contains(&Grant::StatusRead) || caller.scopes.contains(&Grant::PolicyRead) {
        revisions["status_revision"] = json!(state.status_revision());
    }
    let mut workload_kinds = vec!["application"];
    if caller.scopes.contains(&Grant::PolicyRead)
        && let Some(inventory) = state.inventory.snapshot()
    {
        workload_kinds.push("container");
        revisions["inventory_revision"] = json!(inventory.revision());
    }
    let mut operations = vec![
        "capabilities",
        "open_session",
        "open_scoped_session",
        "open_remote_session",
        "close_session",
    ];
    if caller.scopes.contains(&Grant::StatusRead) {
        operations.push("status");
    }
    if caller.scopes.contains(&Grant::ActivityRead) {
        operations.extend(["activity", "activity_changes"]);
        revisions["activity_sequence"] = json!(state.activity.journal_revision().to_string());
    }
    if caller.scopes.contains(&Grant::ActivityManage) {
        operations.extend(["activity_settings", "set_activity", "clear_activity"]);
    }
    if caller.scopes.contains(&Grant::ActivityRead)
        || caller.scopes.contains(&Grant::ActivityManage)
    {
        revisions["activity_generation"] = json!(history::generation(
            state.api_epoch(),
            state.activity.generation()
        ));
    }
    if caller.scopes.contains(&Grant::PolicyRead) {
        operations.extend(["workloads", "rules"]);
        if caller.scopes.contains(&Grant::DestinationsRead) {
            operations.push("export");
            if caller.scopes.contains(&Grant::PolicyManage) {
                operations.extend(["validate_replace", "replace"]);
            }
        }
    }
    if caller.scopes.contains(&Grant::PolicyManage) {
        operations.extend([
            "validate", "apply", "remove", "switch", "confirm", "rollback",
        ]);
    }
    json!({
        "version": 2,
        "device": state.api_device(),
        "permissions": caller.scopes,
        "grant_generation": format!("{}:grants:{}", state.api_epoch(), caller.generation),
        "workload_kinds": workload_kinds,
        "policy_versions": [1, 2],
        "operations": operations,
        "revisions": revisions,
        "cache": state.cache,
    })
}
