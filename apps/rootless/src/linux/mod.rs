mod broker;
mod image_policy;
mod incarnation;
mod isolation;
mod managed;
#[cfg(test)]
mod netns_probe;
mod peer;
mod protocol;
mod runtime;
mod store;
#[cfg(any(test, all(feature = "research-podman-create", debug_assertions)))]
mod tapproof;

use std::ffi::OsString;

use serde::{Deserialize, Serialize};

const ROOT: &str = "/run/palladium-rootless";
const WRAPPER: &str = "/usr/lib/palladium/palladium-rootless";

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("Unsupported rootless runtime operation.")]
    Operation,
    #[error("The rootless admission peer could not be verified.")]
    Peer,
    #[error("The rootless admission connection closed before the expected message.")]
    Closed,
    #[error("The host assignment or one-use approval is missing or stale.")]
    Approval,
    #[error("The exact stopped rootless inventory binding could not be verified.")]
    RecoveryBinding,
    #[error("Palladium cannot verify the image repository for this Podman start.")]
    ImageProvenance,
    #[error("The workload requires an unsupported isolation configuration.")]
    Isolation,
    #[error("The initial process is outside its approved placement ({0}).")]
    Placement(&'static str),
    #[error("The unprivileged runtime command failed.")]
    Runtime,
    #[error("A required local resource is unavailable: {0}.")]
    Io(#[from] std::io::Error),
    #[error("A required local resource is unavailable ({0}): {1}.")]
    Resource(&'static str, std::io::Error),
    #[error(transparent)]
    Guard(#[from] palladium_firewall_guard::Error),
    #[error(transparent)]
    Oci(#[from] palladium_firewall_oci::Error),
}

impl Error {
    fn resource(self, name: &'static str) -> Self {
        match self {
            Self::Io(error) => Self::Resource(name, error),
            error => error,
        }
    }
}

impl From<rustix::io::Errno> for Error {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(error.into())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Engine {
    Docker,
    Podman,
}

fn full_id(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn owner(uid: u32) -> bool {
    !matches!(uid, 0 | 65534 | u32::MAX)
}

pub(crate) fn run(args: Vec<OsString>) -> Result<(), Error> {
    let args: Vec<_> = args
        .iter()
        .map(|arg| arg.to_str().ok_or(Error::Operation))
        .collect::<Result<_, _>>()?;
    match args.as_slice() {
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        [
            "research-verify-podman-acquisition",
            uid,
            instance,
            repository,
        ] => managed::podman::Action::VerifyAcquisition((*repository).to_owned())
            .run(uid.parse().map_err(|_| Error::Operation)?, instance),
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        ["research-probe-podman-callback", uid, instance] => managed::podman::Action::ProbeCallback
            .run(uid.parse().map_err(|_| Error::Operation)?, instance),
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        ["research-start-podman-once", uid, instance] => managed::podman::Action::StartOnce
            .run(uid.parse().map_err(|_| Error::Operation)?, instance),
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        ["research-check-podman-start-status", uid, instance]
        | [
            "research-check-podman-start-status",
            uid,
            instance,
            "--transport",
        ] => managed::podman::Action::CheckStartStatus {
            transport: args.len() == 4,
        }
        .run(uid.parse().map_err(|_| Error::Operation)?, instance),
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        ["research-abort-pending-podman-start", uid, instance] => {
            managed::podman::Action::AbortPendingStart
                .run(uid.parse().map_err(|_| Error::Operation)?, instance)
        }
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        ["research-create-inhibited-podman", uid, instance] => managed::podman::Action::Create
            .run(uid.parse().map_err(|_| Error::Operation)?, instance)
            .map_err(|_| Error::Approval),
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        ["research-recover-inhibited-podman", uid, instance] => managed::podman::Action::Recover
            .run(uid.parse().map_err(|_| Error::Operation)?, instance)
            .map_err(|_| Error::Approval),
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        ["research-restore-inhibited-podman", uid, instance] => managed::podman::Action::Restore
            .run(uid.parse().map_err(|_| Error::Operation)?, instance)
            .map_err(|_| Error::Approval),
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        [
            action
            @ ("research-check-stopped-podman-binding" | "research-check-podman-first-start"),
            uid,
            instance,
        ] => managed::podman::Action::CheckBinding {
            first_start: *action == "research-check-podman-first-start",
        }
        .run(uid.parse().map_err(|_| Error::Operation)?, instance)
        .map_err(|_| Error::Approval),
        #[cfg(all(feature = "research-podman-create", debug_assertions))]
        [
            action @ ("research-check-restored-podman-binding"
            | "research-check-restored-podman-image"),
            uid,
            instance,
        ] => managed::podman::Action::CheckRestoredBinding {
            image_continuity: *action == "research-check-restored-podman-image",
        }
        .run(uid.parse().map_err(|_| Error::Operation)?, instance)
        .map_err(|_| Error::Approval),
        ["serve", uid] => broker::serve(uid.parse().map_err(|_| Error::Operation)?),
        ["enroll-inhibited", uid, id, instance] => managed::Action::Enroll.install(
            uid.parse().map_err(|_| Error::Operation)?,
            id,
            instance,
        ),
        ["restore-inhibited", uid, id, instance] => managed::Action::Restore.install(
            uid.parse().map_err(|_| Error::Operation)?,
            id,
            instance,
        ),
        ["recover", uid, id, instance] => {
            broker::recover(uid.parse().map_err(|_| Error::Operation)?, id, instance)
        }
        [action @ ("install" | "arm" | "disarm" | "retire"), uid, id] => {
            broker::admin(action, uid.parse().map_err(|_| Error::Operation)?, id)
        }
        _ => runtime::wrap(&args),
    }
}
