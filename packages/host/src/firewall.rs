//! Unprivileged adapter for the Linux firewall socket. The service authenticates each caller.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use palladium_firewall::contract::v2;
use palladium_firewall::contract::{
    Activity, ActivityFilter, ActivitySettings, MAX_REQUEST, Request, Response, Status,
};
use palladium_firewall::policy::PolicyVersion;
use palladium_firewall::rules::{AppRule, Rules};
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
    FinishNetworkScope {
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
    let rules = call::<Rules>(&Request::Rules)?;
    let (activity, activity_problem) = match activity(ActivityFilter::default()) {
        Ok(activity) => (Some(activity), None),
        Err(error) => (None, Some(error.message)),
    };
    let mut status = serde_json::to_value(status).map_err(|_| Failure::stopped())?;
    status["kind"] = json!("available");
    if let Ok(scope) = versioned(v2::Operation::Status {}, None)
        && scope.get("policy_version").is_some()
    {
        status["policy_version"] = scope["policy_version"].clone();
        status["saved_policy_version"] = scope["saved_policy_version"].clone();
    }
    Ok(
        json!({ "status": status, "rules": rules.apps, "activity": activity, "activity_problem": activity_problem }),
    )
}

pub(crate) fn activity(filter: ActivityFilter) -> Result<Activity, Failure> {
    call(&Request::Activity { filter })
}

pub(crate) fn change(operation: Operation) -> Result<Value, Failure> {
    let request = match operation {
        Operation::Enable => return lifecycle("enable"),
        Operation::Disable => return lifecycle("disable"),
        Operation::Put { rule } => Request::Put { rule },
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
        Operation::FinishNetworkScope {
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
    let affected = backup
        .policy
        .apps
        .iter()
        .filter(|rule| rule.mode != palladium_firewall::rules::Mode::Allow)
        .count();
    let mut preview = versioned(
        v2::Operation::ValidateReplace {
            expected_revision: revision.clone(),
            backup: v2::Import::Versioned(backup),
            container_incarnations: Default::default(),
        },
        None,
    )?;
    preview["expected_revision"] = json!(revision);
    preview["applications_affected"] = json!(affected);
    Ok(preview)
}

fn try_network_scope(expected_revision: String, version: PolicyVersion) -> Result<Value, Failure> {
    let backup = network_scope_backup(version)?;
    let session = versioned(v2::Operation::OpenSession {}, None)?["session"]
        .as_str()
        .ok_or_else(unreachable_service)?
        .to_owned();
    let result = versioned(
        v2::Operation::Replace {
            expected_revision,
            backup: v2::Import::Versioned(backup),
            container_incarnations: Default::default(),
        },
        Some(session.clone()),
    );
    let mut trial = match result {
        Ok(trial) => trial,
        Err(error) => {
            let _ = versioned(v2::Operation::CloseSession {}, Some(session));
            return Err(error);
        }
    };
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
    let mut request = v2::Request::from(operation);
    request.session = session;
    let stream = UnixStream::connect(SOCKET).map_err(|_| unreachable_service())?;
    let response: v2::Reply<Value> = send(stream, &request)?;
    response
        .into_result()
        .map_err(|error| Failure::new(&error.message))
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
