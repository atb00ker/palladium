//! The Windows desktop talks to the service over its verified local control pipe.

pub(crate) mod dialogs;

use std::io;

use palladium_firewall::contract::{
    Activity, ActivityFilter, ActivitySettings, Request, Response, Status,
};
use palladium_firewall::rules::{AppRule, Rules};
use palladium_firewall_windows_control::{ask, is_service_installed};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::async_runtime::spawn_blocking;

#[derive(Debug, Serialize)]
pub(crate) struct Failure {
    is_cancelled: bool,
    message: String,
}

impl Failure {
    fn new(message: impl Into<String>) -> Self {
        Self {
            is_cancelled: false,
            message: message.into(),
        }
    }
}

enum RequestError {
    Pipe(io::Error),
    Rejected(String),
    InvalidResponse,
}

impl From<RequestError> for Failure {
    fn from(error: RequestError) -> Self {
        match error {
            RequestError::Pipe(error) if error.kind() == io::ErrorKind::InvalidData => {
                Self::new("The firewall request or response is invalid or too large.")
            }
            RequestError::Pipe(error) => Self::new(unavailable(&error).message()),
            RequestError::Rejected(message) => Self::new(message),
            RequestError::InvalidResponse => {
                Self::new("The firewall service sent an invalid reply.")
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
struct WindowsStatus {
    #[serde(flatten)]
    service: Status,
    activity_allowed_supported: bool,
    activity_connections_available: bool,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DesktopStatus {
    Available(WindowsStatus),
    Unavailable,
    Offline,
    Permission,
}

impl DesktopStatus {
    fn message(&self) -> &'static str {
        match self {
            Self::Unavailable => "Install the Palladium firewall service first.",
            Self::Permission => "Windows did not grant access to the Palladium firewall service.",
            Self::Offline | Self::Available(_) => {
                "The Palladium firewall service could not be reached. Refresh and try again."
            }
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Snapshot {
    status: DesktopStatus,
    rules: Vec<AppRule>,
    activity: Option<Activity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    activity_problem: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    Enable,
    Disable,
    Put { rule: AppRule },
    Remove { app: String },
    Confirm,
    SetActivity { settings: ActivitySettings },
    ClearActivity,
}

impl From<Operation> for Request {
    fn from(operation: Operation) -> Self {
        match operation {
            Operation::Enable => Self::Switch { on: true },
            Operation::Disable => Self::Switch { on: false },
            Operation::Put { rule } => Self::Put { rule },
            Operation::Remove { app } => Self::Remove { app },
            Operation::Confirm => Self::Confirm,
            Operation::SetActivity { settings } => Self::SetActivity { settings },
            Operation::ClearActivity => Self::ClearActivity,
        }
    }
}

#[tauri::command]
pub(crate) async fn firewall_snapshot() -> Result<Snapshot, Failure> {
    run(snapshot).await
}

#[tauri::command]
pub(crate) async fn firewall_activity(filter: ActivityFilter) -> Result<Activity, Failure> {
    run(move || Ok(request(&Request::Activity { filter })?)).await
}

#[tauri::command]
pub(crate) async fn firewall_change(operation: Operation) -> Result<Snapshot, Failure> {
    run(move || change(&operation.into())).await
}

fn change(change: &Request) -> Result<Snapshot, Failure> {
    request::<Value>(change)?;
    snapshot()
}

fn snapshot() -> Result<Snapshot, Failure> {
    let read = || -> Result<Snapshot, RequestError> {
        let status = request(&Request::Status)?;
        let rules: Rules = request(&Request::Rules)?;
        let (activity, activity_problem) = match request(&Request::Activity {
            filter: ActivityFilter::default(),
        }) {
            Ok(activity) => (Some(activity), None),
            Err(error) => (None, Some(Failure::from(error).message)),
        };
        Ok(Snapshot {
            status: DesktopStatus::Available(status),
            rules: rules.apps,
            activity,
            activity_problem,
        })
    };
    match read() {
        Ok(snapshot) => Ok(snapshot),
        Err(RequestError::Pipe(error)) if error.kind() != io::ErrorKind::InvalidData => {
            Ok(Snapshot {
                status: unavailable(&error),
                rules: Vec::new(),
                activity: None,
                activity_problem: None,
            })
        }
        Err(error) => Err(error.into()),
    }
}

fn unavailable(error: &io::Error) -> DesktopStatus {
    if error.kind() == io::ErrorKind::PermissionDenied {
        return DesktopStatus::Permission;
    }
    match is_service_installed() {
        Ok(false) => DesktopStatus::Unavailable,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => DesktopStatus::Permission,
        _ => DesktopStatus::Offline,
    }
}

fn request<T: DeserializeOwned>(request: &Request) -> Result<T, RequestError> {
    decode(ask(request).map_err(RequestError::Pipe)?)
}

fn decode<T: DeserializeOwned>(response: Response) -> Result<T, RequestError> {
    if !response.ok {
        return Err(RequestError::Rejected(response.error.unwrap_or_else(
            || "The firewall service rejected the request.".into(),
        )));
    }
    serde_json::from_value(response.result.unwrap_or(Value::Null))
        .map_err(|_| RequestError::InvalidResponse)
}

async fn run<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Failure> + Send + 'static,
) -> Result<T, Failure> {
    spawn_blocking(work).await.unwrap_or_else(|error| {
        tracing::error!(error = %error, "dca.command.failed");
        Err(Failure::new(
            "Palladium stopped unexpectedly. Refresh before retrying.",
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_status_carries_the_service_activity_capabilities() {
        let service = serde_json::json!({
            "on": true,
            "enforcing": true,
            "apps": 1,
            "cgroups": 1,
            "pending": 30,
            "activity_allowed_supported": false,
            "activity_connections_available": true,
        });
        let status = serde_json::from_value(service).expect("Windows service status");
        let value = serde_json::to_value(DesktopStatus::Available(status)).expect("desktop status");
        assert_eq!(value["kind"], "available");
        assert_eq!(value["activity_allowed_supported"], false);
        assert_eq!(value["activity_connections_available"], true);
        assert_eq!(value["pending"], 30);
    }

    #[test]
    fn the_switch_controls_enforcement_through_the_service() {
        assert_eq!(
            Request::from(Operation::Enable),
            Request::Switch { on: true }
        );
        assert_eq!(
            Request::from(Operation::Disable),
            Request::Switch { on: false }
        );
    }
}
