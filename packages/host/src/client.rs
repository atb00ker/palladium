use std::path::Path;

use serde_json::Value;
use zbus::blocking::{Connection, Proxy};
use zbus::fdo;

use crate::call::empty_overview;
use crate::service::Reply;
use crate::{Call, Failure, NAME, PATH, VERSION};

const NO_SERVICE: &str = "Install the palladium-helper package to see and change the rules of this machine. Practice Mode works without it.";

/// Whether this program runs inside a Flatpak.
pub fn is_sandboxed() -> bool {
    Path::new("/.flatpak-info").exists()
}

/// Answers a question of the window, here or through the service outside the sandbox.
pub fn ask(call: Call) -> Result<Value, Failure> {
    if !is_sandboxed() {
        return call.answer();
    }
    match send(&call) {
        Ok(Reply::Answer(answer)) => Ok(answer),
        Ok(Reply::Failure(failure)) => Err(failure),
        Ok(Reply::OtherVersion(version)) => answer_alone(
            call,
            &format!(
                "The installed palladium-helper is version {version}. Install version {VERSION} to match this app."
            ),
        ),
        Err(Unreachable::Missing) => answer_alone(call, NO_SERVICE),
        Err(Unreachable::Lost(_)) => Err(Failure::new(
            "The Palladium helper stopped. Refresh before retrying.",
        )),
    }
}

#[derive(Debug, thiserror::Error)]
enum Unreachable {
    #[error("no such service")]
    Missing,
    #[error(transparent)]
    Lost(zbus::Error),
}

impl From<zbus::Error> for Unreachable {
    fn from(error: zbus::Error) -> Self {
        // The sandbox hides a service that is not installed.
        let is_missing = match &error {
            zbus::Error::FDO(error) => is_unknown(error),
            zbus::Error::MethodError(name, ..) => name.ends_with(".ServiceUnknown"),
            _ => false,
        };
        if is_missing {
            Self::Missing
        } else {
            Self::Lost(error)
        }
    }
}

fn is_unknown(error: &fdo::Error) -> bool {
    matches!(
        error,
        fdo::Error::ServiceUnknown(_) | fdo::Error::NameHasNoOwner(_)
    )
}

fn send(call: &Call) -> Result<Reply, Unreachable> {
    let call =
        serde_json::to_string(call).map_err(|error| zbus::Error::Failure(error.to_string()))?;
    let connection = Connection::session()?;
    let reply: String = Proxy::new(&connection, NAME, PATH, NAME)?.call("Ask", &(VERSION, call))?;
    Ok(serde_json::from_str(&reply).map_err(|error| zbus::Error::Failure(error.to_string()))?)
}

/// What a sandbox can say about a machine it cannot reach: enough for Practice Mode.
pub(crate) fn answer_alone(call: Call, problem: &str) -> Result<Value, Failure> {
    match call {
        Call::Overview => empty_overview(problem),
        // Neither needs the machine, and nothing here holds a file of it.
        Call::Activity | Call::Review(_) | Call::PathKind(_) | Call::Proposals => call.answer(),
        _ => Err(Failure::new(problem)),
    }
}
