//! Unprivileged adapter for the Linux firewall socket. The service authenticates each caller.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use palladium_firewall::contract::{
    Activity, ActivityFilter, ActivitySettings, MAX_REQUEST, Request, Response, Status,
};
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
    Put { rule: AppRule },
    Enable,
    Disable,
    Confirm,
    SetActivity { settings: ActivitySettings },
    ClearActivity,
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
    };
    call::<Value>(&request)?;
    snapshot()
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
    mut stream: UnixStream,
    request: &Request,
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
    let response: Response = serde_json::from_slice(&line).map_err(|_| unreachable_service())?;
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
