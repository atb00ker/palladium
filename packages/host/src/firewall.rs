//! Unprivileged adapter for the Linux firewall socket. The service authenticates each caller.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use palladium_firewall::contract::v2;
use palladium_firewall::contract::{
    Activity, ActivityFilter, ActivitySettings, MAX_REQUEST, Request, Response, Status,
};
use palladium_firewall::image_repository::ImageRepository;
use palladium_firewall::policy::PolicyVersion;
use palladium_firewall::rules::{AppRule, Mode, Rules};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Failure;

const PROGRAM: &str = "/usr/bin/palladium-firewalld";
const SOCKET: &str = "/run/palladium/firewall.sock";
const TIMEOUT: Option<Duration> = Some(Duration::from_secs(12));

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Put {
        rule: AppRule,
        expected_revision: Option<String>,
    },
    Enable,
    Disable,
    Confirm,
    SetActivity {
        settings: ActivitySettings,
    },
    ClearActivity,
    PreviewNetworkScope,
    TryNetworkScope {
        expected_revision: String,
        version: PolicyVersion,
    },
    FinishTrial {
        session: String,
        revision: String,
        keep: bool,
    },
}

pub(crate) fn snapshot() -> Result<Value, Failure> {
    let status = match UnixStream::connect(SOCKET) {
        Ok(stream) => exchange::<Status>(stream, &Request::Status)?,
        Err(error) => return unavailable(error),
    };
    let before = versioned(v2::Operation::Status {}, None).ok();
    let rules = call::<Rules>(&Request::Rules)?;
    let (activity, activity_problem) = match activity(ActivityFilter::default()) {
        Ok(activity) => (Some(activity), None),
        Err(error) => (None, Some(error.message)),
    };
    let mut status = serde_json::to_value(status).map_err(|_| Failure::stopped())?;
    status["kind"] = json!("available");
    if let Some(before) = before
        && let Ok(scope) = versioned(v2::Operation::Status {}, None)
        && scope["rules_revision"] == before["rules_revision"]
        && scope["status_revision"] == before["status_revision"]
    {
        status["policy_version"] = scope.get("policy_version").cloned().unwrap_or(json!(1));
        status["saved_policy_version"] = scope
            .get("saved_policy_version")
            .cloned()
            .unwrap_or(json!(1));
        status["rules_revision"] = scope["rules_revision"].clone();
        status["pending_revision"] = scope["pending"]["revision"].clone();
        status["can_change_scope"] = json!(scope.get("policy_version").is_some());
    }
    Ok(
        json!({ "status": status, "rules": rules.apps, "activity": activity, "activity_problem": activity_problem }),
    )
}

pub(crate) fn containers() -> Value {
    let workloads = match versioned_reply(v2::Operation::Workloads {}, None) {
        Ok(reply) => match reply.into_result() {
            Ok(workloads) => workloads,
            Err(error) if error.code == v2::ErrorCode::PermissionDenied => {
                return json!({"kind":"permission"});
            }
            Err(_) => return json!({"kind":"unavailable"}),
        },
        Err(_) => return json!({"kind":"unavailable"}),
    };
    let capabilities = versioned_reply(v2::Operation::Capabilities {}, None)
        .ok()
        .and_then(|reply| reply.into_result().ok());
    let Some(capabilities) = capabilities else {
        return json!({"kind":"unavailable"});
    };
    let Some(mut rows) = project_containers(&workloads, &capabilities) else {
        return json!({"kind":"unavailable"});
    };
    let rules = versioned(v2::Operation::Rules {}, None).ok();
    if let Some(modes) = rules
        .as_ref()
        .and_then(|rules| saved_container_modes(&workloads, &capabilities, rules))
    {
        for row in &mut rows {
            if let Some(Some(mode)) = row["id"].as_str().and_then(|id| modes.get(id)) {
                row["saved_mode"] = json!(mode);
            }
        }
    }
    let mut result = json!({"kind":"available","containers":rows});
    if let Some(image_rules) = rules.as_ref().and_then(project_image_rules) {
        result["image_rules"] = json!(image_rules);
    }
    result
}

#[derive(Deserialize, serde::Serialize)]
struct ImageRuleSummary {
    repository: ImageRepository,
    saved_mode: Option<Mode>,
    pending: bool,
}

fn project_image_rules(rules: &Value) -> Option<Vec<ImageRuleSummary>> {
    let rows = rules.get("image_rules")?.as_array()?;
    let mut repositories = BTreeSet::new();
    let mut summaries = Vec::new();
    for row in rows {
        if row["coverage"] != "unsupported" || !row["effective_mode"].is_null() {
            return None;
        }
        let summary: ImageRuleSummary = serde_json::from_value(row.clone()).ok()?;
        if !repositories.insert(summary.repository.clone())
            || (summary.saved_mode.is_none() && !summary.pending)
        {
            return None;
        }
        summaries.push(summary);
    }
    Some(summaries)
}

fn saved_container_modes<'a>(
    workloads: &Value,
    caps: &Value,
    rules: &'a Value,
) -> Option<BTreeMap<&'a str, Option<Mode>>> {
    for field in ["inventory_revision", "rules_revision", "status_revision"] {
        let revision = workloads[field]
            .as_str()
            .filter(|value| !value.is_empty())?;
        if rules[field] != revision || caps["revisions"][field] != revision {
            return None;
        }
    }
    let mut modes = BTreeMap::new();
    for row in rules["rules"].as_array()? {
        match row["target"]["kind"].as_str()? {
            "application" => continue,
            "container" => {}
            _ => return None,
        }
        let id = row["target"]["id"].as_str().filter(|id| digest_id(id))?;
        let mode = match row.get("saved_mode")? {
            Value::Null => None,
            value => Some(Mode::deserialize(value).ok()?),
        };
        if modes.insert(id, mode).is_some() {
            return None;
        }
    }
    Some(modes)
}

fn digest_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn inventory_revision(revision: &str) -> bool {
    let Some((watcher, report)) = revision.split_once(':') else {
        return false;
    };
    watcher.len() == 36
        && watcher.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                matches!(byte, b'0'..=b'9' | b'a'..=b'f')
            }
        })
        && digest_id(report)
}

fn project_containers(workloads: &Value, caps: &Value) -> Option<Vec<Value>> {
    let revision = workloads["inventory_revision"].as_str()?;
    if !inventory_revision(revision)
        || caps["revisions"]["inventory_revision"].as_str() != Some(revision)
        || !caps["workload_kinds"]
            .as_array()?
            .iter()
            .any(|kind| kind == "container")
    {
        return None;
    }
    let mut ids = BTreeSet::new();
    let mut containers = Vec::new();
    for row in workloads["workloads"].as_array()? {
        match row["target"]["kind"].as_str()? {
            "application" => continue,
            "container" => {}
            _ => return None,
        }
        let id = row["target"]["id"].as_str()?;
        if !digest_id(id) || !ids.insert(id) {
            return None;
        }
        containers.push(project_container(row, id)?);
    }
    Some(containers)
}

fn project_container(row: &Value, id: &str) -> Option<Value> {
    let runtime = row["runtime"].as_str()?;
    let owner = u32::try_from(row["owner_uid"].as_u64()?).ok()?;
    let instance = row["instance"].as_str()?;
    let name = row["display_name"].as_str()?;
    let coverage = row["coverage"].as_str()?;
    let reason = row["reason"].as_str()?;
    if !matches!(runtime, "docker" | "podman")
        || owner == u32::MAX
        || !(1..=128).contains(&instance.len())
        || !instance
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        || name.len() > 256
        || name.chars().any(char::is_control)
        || !matches!(
            (coverage, reason),
            ("unsupported", "first_packet_unverified" | "unbound")
                | (
                    "offline",
                    "container_stopped"
                        | "runtime_offline"
                        | "missing_container"
                        | "repair_binding"
                        | "unbound"
                )
        )
    {
        return None;
    }
    Some(json!({
        "id": id, "runtime": runtime, "owner_uid": owner, "instance": instance,
        "display_name": name, "coverage": coverage, "reason": reason
    }))
}

pub(crate) fn activity(filter: ActivityFilter) -> Result<Activity, Failure> {
    call(&Request::Activity { filter })
}

pub(crate) fn change(operation: Operation) -> Result<Value, Failure> {
    let request = match operation {
        Operation::Enable => return lifecycle("enable"),
        Operation::Disable => return lifecycle("disable"),
        Operation::Put {
            rule,
            expected_revision,
        } => {
            return apply_reviewed_rule(rule, expected_revision);
        }
        Operation::Confirm => Request::Confirm,
        Operation::SetActivity { settings } => Request::SetActivity { settings },
        Operation::ClearActivity => Request::ClearActivity,
        Operation::PreviewNetworkScope => return preview_network_scope(),
        Operation::TryNetworkScope {
            expected_revision,
            version,
        } => {
            return try_network_scope(expected_revision, version);
        }
        Operation::FinishTrial {
            session,
            revision,
            keep,
        } => {
            let operation = if keep {
                v2::Operation::Confirm {
                    pending_revision: revision,
                }
            } else {
                v2::Operation::Rollback {
                    pending_revision: revision,
                }
            };
            versioned(operation, Some(session.clone()))?;
            let _ = versioned(v2::Operation::CloseSession {}, Some(session));
            return snapshot();
        }
    };
    call::<Value>(&request)?;
    snapshot()
}

fn apply_reviewed_rule(rule: AppRule, expected_revision: Option<String>) -> Result<Value, Failure> {
    let expected_revision = expected_revision.ok_or_else(|| {
        Failure::new("Refresh the firewall and review this rule again before applying it.")
    })?;
    let (trial, session) = begin_review(v2::Operation::Apply {
        target: v2::Target {
            kind: v2::WorkloadKind::Application,
            id: rule.app,
        },
        expected_revision,
        expected_incarnation: None,
        rule: v2::Rule {
            mode: rule.mode,
            sites: rule.sites,
        },
    })?;
    let mut snapshot = snapshot()?;
    if let Some(revision) = trial["pending"]["revision"].as_str() {
        snapshot["desktop_trial"] = json!({"revision": revision, "session": session});
    } else {
        let _ = versioned(v2::Operation::CloseSession {}, Some(session));
    }
    Ok(snapshot)
}

fn begin_review(operation: v2::Operation) -> Result<(Value, String), Failure> {
    let session = versioned(v2::Operation::OpenSession {}, None)?["session"]
        .as_str()
        .ok_or_else(unreachable_service)?
        .to_owned();
    match versioned(operation, Some(session.clone())) {
        Ok(trial) => Ok((trial, session)),
        Err(error) => {
            let _ = versioned(v2::Operation::CloseSession {}, Some(session));
            Err(error)
        }
    }
}

fn preview_network_scope() -> Result<Value, Failure> {
    let status = versioned(v2::Operation::Status {}, None)?;
    let revision = status["rules_revision"]
        .as_str()
        .ok_or_else(unreachable_service)?
        .to_owned();
    let version = match status["saved_policy_version"].as_u64() {
        Some(1) => PolicyVersion::V2,
        Some(2) => PolicyVersion::V1,
        _ => {
            return Err(Failure::new(
                "Update the firewall service to review network scope.",
            ));
        }
    };
    let backup = network_scope_backup(version)?;
    let mut preview = versioned(
        v2::Operation::ValidateReplace {
            expected_revision: revision.clone(),
            backup: v2::Import::Versioned(backup),
            container_incarnations: Default::default(),
        },
        None,
    )?;
    preview["expected_revision"] = json!(revision);
    Ok(preview)
}

fn try_network_scope(expected_revision: String, version: PolicyVersion) -> Result<Value, Failure> {
    let backup = network_scope_backup(version)?;
    let (mut trial, session) = begin_review(v2::Operation::Replace {
        expected_revision,
        backup: v2::Import::Versioned(backup),
        container_incarnations: Default::default(),
    })?;
    trial["session"] = json!(session);
    Ok(trial)
}

fn network_scope_backup(version: PolicyVersion) -> Result<v2::Backup, Failure> {
    let backup = versioned(v2::Operation::Export {}, None)?;
    let mut backup: v2::Backup =
        serde_json::from_value(backup).map_err(|_| unreachable_service())?;
    if !backup.containers.is_empty() {
        return Err(Failure::new(
            "Use the firewall CLI to review application scope alongside saved container rules.",
        ));
    }
    backup.policy.version = version;
    Ok(backup)
}

fn versioned(operation: v2::Operation, session: Option<String>) -> Result<Value, Failure> {
    versioned_reply(operation, session)?
        .into_result()
        .map_err(|error| Failure::new(&error.message))
}

fn versioned_reply(
    operation: v2::Operation,
    session: Option<String>,
) -> Result<v2::Reply<Value>, Failure> {
    let mut request = v2::Request::from(operation);
    request.session = session;
    let stream = UnixStream::connect(SOCKET).map_err(|_| unreachable_service())?;
    send(stream, &request)
}

fn lifecycle(action: &'static str) -> Result<Value, Failure> {
    if !Path::new(PROGRAM).is_file() {
        return Err(Failure::new(
            "Install the Palladium firewall service first.",
        ));
    }
    let status = std::process::Command::new("/usr/bin/pkexec")
        .args([PROGRAM, action])
        .status()
        .map_err(|_| Failure::new("Could not start firewall authorization."))?;
    if status.code() == Some(126) {
        return Err(Failure {
            is_cancelled: true,
            message: "Authorization cancelled.".into(),
        });
    }
    if !status.success() {
        return Err(Failure::new(
            "Could not change the firewall service. Check system service status.",
        ));
    }
    if action == "enable"
        && let Ok(status) = call::<Status>(&Request::Status)
        && !status.on
    {
        call::<Value>(&Request::Switch { on: true })?;
    }
    snapshot()
}

fn unavailable(error: std::io::Error) -> Result<Value, Failure> {
    let kind = match error.kind() {
        std::io::ErrorKind::PermissionDenied => "permission",
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
            if !Path::new(PROGRAM).is_file() {
                "unavailable"
            } else if std::process::Command::new("/usr/bin/systemctl")
                .args(["is-enabled", "palladium-firewalld.service"])
                .output()
                .is_ok_and(|result| result.stdout.trim_ascii() == b"disabled")
            {
                "stopped"
            } else {
                "offline"
            }
        }
        _ => return Err(unreachable_service()),
    };
    Ok(json!({ "status": { "kind": kind }, "rules": [], "activity": null }))
}

fn call<T: serde::de::DeserializeOwned>(request: &Request) -> Result<T, Failure> {
    let stream = UnixStream::connect(SOCKET).map_err(|_| unreachable_service())?;
    exchange(stream, request)
}

fn unreachable_service() -> Failure {
    Failure::new("The firewall service could not be reached. Refresh and try again.")
}

fn exchange<T: serde::de::DeserializeOwned>(
    stream: UnixStream,
    request: &Request,
) -> Result<T, Failure> {
    let response: Response = send(stream, request)?;
    if !response.ok {
        return Err(Failure::new(
            response
                .error
                .as_deref()
                .unwrap_or("The firewall rejected the change."),
        ));
    }
    serde_json::from_value(response.result.unwrap_or(Value::Null))
        .map_err(|_| unreachable_service())
}

fn send<T: serde::de::DeserializeOwned>(
    mut stream: UnixStream,
    request: &impl serde::Serialize,
) -> Result<T, Failure> {
    let peer = rustix::net::sockopt::socket_peercred(&stream).map_err(|_| unreachable_service())?;
    if !peer.uid.is_root() {
        return Err(Failure::new(
            "The firewall socket does not belong to the system service.",
        ));
    }
    stream
        .set_read_timeout(TIMEOUT)
        .map_err(|_| unreachable_service())?;
    stream
        .set_write_timeout(TIMEOUT)
        .map_err(|_| unreachable_service())?;
    let payload = serde_json::to_vec(request).map_err(|_| Failure::stopped())?;
    if payload.len() as u64 >= MAX_REQUEST {
        return Err(Failure::new("The firewall request is too large."));
    }
    stream
        .write_all(&payload)
        .map_err(|_| unreachable_service())?;
    stream.write_all(b"\n").map_err(|_| unreachable_service())?;
    let mut line = Vec::new();
    BufReader::new(stream)
        .take(2 * MAX_REQUEST)
        .read_until(b'\n', &mut line)
        .map_err(|_| unreachable_service())?;
    if line.last() != Some(&b'\n') {
        return Err(unreachable_service());
    }
    serde_json::from_slice(&line).map_err(|_| unreachable_service())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inventory() -> (Value, Value) {
        let revision = format!("381ca7f6-f07b-41fd-ba95-81a0187a8957:{}", "a".repeat(64));
        (
            json!({"inventory_revision":revision,"workloads":[]}),
            json!({"revisions":{"inventory_revision":revision},"workload_kinds":["application","container"]}),
        )
    }

    fn row(id: &str, coverage: &str, reason: &str) -> Value {
        json!({
            "target":{"kind":"container","id":id},
            "runtime":"podman","owner_uid":1000,"instance":"local","display_name":"worker",
            "coverage":coverage,"reason":reason,"incarnation":"private","engine_id":"private",
            "destinations":["private"],
        })
    }

    #[test]
    fn distinguishes_empty_inventory_from_missing_or_changed_inventory() {
        let (mut workloads, mut caps) = inventory();
        assert_eq!(project_containers(&workloads, &caps), Some(vec![]));
        caps["revisions"]["inventory_revision"] = json!("changed");
        assert!(project_containers(&workloads, &caps).is_none());
        let (_, caps) = inventory();
        workloads
            .as_object_mut()
            .unwrap()
            .remove("inventory_revision");
        assert!(project_containers(&workloads, &caps).is_none());
    }

    #[test]
    fn projects_same_names_separately_and_ignores_application_ids() {
        let (mut workloads, caps) = inventory();
        let same = "a".repeat(64);
        let other = "b".repeat(64);
        workloads["workloads"] = json!([
            {"target":{"kind":"application","id":same}},
            row(&same, "offline", "runtime_offline"),
            row(&other, "unsupported", "first_packet_unverified")
        ]);
        assert_eq!(
            project_containers(&workloads, &caps),
            Some(vec![
                json!({"id":same,"runtime":"podman","owner_uid":1000,"instance":"local",
                       "display_name":"worker","coverage":"offline","reason":"runtime_offline"}),
                json!({"id":other,"runtime":"podman","owner_uid":1000,"instance":"local",
                       "display_name":"worker","coverage":"unsupported","reason":"first_packet_unverified"}),
            ])
        );
    }

    #[test]
    fn refuses_ambiguous_or_inconsistent_container_rows() {
        let (mut workloads, caps) = inventory();
        let id = "a".repeat(64);
        let offline = row(&id, "offline", "runtime_offline");
        workloads["workloads"] = json!([offline, offline]);
        assert!(project_containers(&workloads, &caps).is_none());
        workloads["workloads"] = json!([row(&id, "unsupported", "runtime_offline")]);
        assert!(project_containers(&workloads, &caps).is_none());
        workloads["workloads"] = json!([row(&id, "active", "first_packet_unverified")]);
        assert!(project_containers(&workloads, &caps).is_none());
        workloads["workloads"] = json!([row("raw-engine-id", "offline", "runtime_offline")]);
        assert!(project_containers(&workloads, &caps).is_none());
    }

    #[test]
    fn image_rule_summary_keeps_saved_mode_without_effect_or_destinations() {
        let mut rules = json!({"image_rules": [{
            "repository": "docker.io/atb00ker/palladium",
            "saved_mode": "limit",
            "effective_mode": null,
            "coverage": "unsupported",
            "pending": true,
            "sites": ["private.example"],
        }]});
        assert_eq!(
            json!(project_image_rules(&rules).unwrap()),
            json!([{
                "repository": "docker.io/atb00ker/palladium",
                "saved_mode": "limit",
                "pending": true,
            }])
        );
        let mut active = rules.clone();
        active["image_rules"][0]["effective_mode"] = json!("limit");
        assert!(project_image_rules(&active).is_none());
        rules["image_rules"][0]["repository"] = json!("atb00ker/palladium:latest");
        assert!(project_image_rules(&rules).is_none());
        assert!(project_image_rules(&json!({})).is_none());
    }

    #[test]
    fn saved_container_modes_require_coherent_workload_rule_and_capability_reads() {
        let (mut workloads, mut caps) = inventory();
        let id = "b".repeat(64);
        for (field, value) in [("rules_revision", "r1"), ("status_revision", "s1")] {
            workloads[field] = json!(value);
            caps["revisions"][field] = json!(value);
        }
        let mut rules = json!({
            "inventory_revision":workloads["inventory_revision"],
            "rules_revision":"r1","status_revision":"s1","rules":[
              {"target":{"kind":"application","id":id},"saved_mode":"block"},
              {"target":{"kind":"container","id":id},"saved_mode":"allow"},
            ],
        });
        assert_eq!(
            saved_container_modes(&workloads, &caps, &rules)
                .unwrap()
                .get(id.as_str()),
            Some(&Some(Mode::Allow))
        );
        for field in ["inventory_revision", "rules_revision", "status_revision"] {
            let mut drift = caps.clone();
            drift["revisions"][field] = json!("changed");
            assert!(saved_container_modes(&workloads, &drift, &rules).is_none());
        }
        rules["rules"][0] = rules["rules"][1].clone();
        assert!(saved_container_modes(&workloads, &caps, &rules).is_none());
    }
}
