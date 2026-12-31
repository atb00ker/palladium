#[cfg(target_os = "linux")]
mod inventory;

#[cfg(target_os = "linux")]
const DIAGNOSE_PODMAN_STOPPED: &str = "--diagnose-rootless-podman-stopped";

#[cfg(all(
    target_os = "linux",
    feature = "research-podman-stopped-profile",
    debug_assertions
))]
const VERIFY_PODMAN_PROFILE: &str = "--verify-rootless-podman-profile";

#[cfg(all(
    target_os = "linux",
    feature = "research-podman-stopped-profile",
    debug_assertions
))]
const PREFLIGHT_PODMAN_PROFILE: &str = "--preflight-rootless-podman-profile";

#[cfg(target_os = "linux")]
const VERIFY_PODMAN_RUNNING: &str = "--verify-rootful-podman-running-binding";

#[cfg(target_os = "linux")]
fn mode(args: &[std::ffi::OsString]) -> Result<inventory::Mode<'_>, &'static str> {
    use crate::inventory::{ImageRepository, Mode, PodmanStopped, Runtime, Scope, StoppedBinding};

    const USAGE: &str = "Usage: palladium-inventory [--watch | --stream | --image-repository INSTANCE FULL_ID [TARGET] | --verify-rootless-image-repository (docker|podman) OWNER_UID INSTANCE TARGET FULL_ID | --verify-stopped-binding INSTANCE TARGET FULL_ID | --verify-rootful-stopped-binding (docker|podman) INSTANCE TARGET FULL_ID | --verify-rootless-stopped-binding (docker|podman) OWNER_UID INSTANCE TARGET FULL_ID | --diagnose-rootless-podman-stopped OWNER_UID OWNER_GID LISTENER_PID INSTANCE TARGET FULL_ID]";
    let runtime = |engine: &std::ffi::OsStr| match engine.to_str() {
        Some("docker") => Ok(Runtime::Docker),
        Some("podman") => Ok(Runtime::Podman),
        _ => Err(USAGE),
    };
    let rootless = |engine: &std::ffi::OsStr, owner: &std::ffi::OsStr| {
        let owner = owner
            .to_str()
            .and_then(|owner| owner.parse().ok())
            .ok_or(USAGE)?;
        Ok(Scope::Rootless(runtime(engine)?, owner))
    };
    Ok(match args {
        [] => Mode::Once,
        #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
        [arg] if arg == VERIFY_PODMAN_PROFILE => Mode::VerifyPodmanProfile,
        #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
        [arg] if arg == PREFLIGHT_PODMAN_PROFILE => Mode::PreflightPodmanProfile,
        [arg] if arg == "--verify-inhibited-docker" => Mode::InhibitedDocker,
        [arg] if arg == "--watch" => Mode::Watch,
        [arg] if arg == "--stream" => Mode::Stream,
        [arg] if arg == VERIFY_PODMAN_RUNNING => Mode::VerifyRunningPodman,
        [arg, instance, container, target @ ..]
            if arg == "--image-repository" && target.len() <= 1 =>
        {
            Mode::ImageRepository(ImageRepository {
                scope: Scope::Configured,
                instance: instance.to_str().ok_or(USAGE)?,
                container: container.to_str().ok_or(USAGE)?,
                target: target
                    .first()
                    .map(|value| value.to_str().ok_or(USAGE))
                    .transpose()?,
            })
        }
        [arg, engine, owner, instance, target, container]
            if arg == "--verify-rootless-image-repository" =>
        {
            Mode::ImageRepository(ImageRepository {
                scope: rootless(engine, owner)?,
                instance: instance.to_str().ok_or(USAGE)?,
                container: container.to_str().ok_or(USAGE)?,
                target: Some(target.to_str().ok_or(USAGE)?),
            })
        }
        #[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
        [arg, uid] if arg == "--stream-pause-fixture" => {
            let uid = uid
                .to_str()
                .and_then(|uid| uid.parse().ok())
                .filter(|uid| *uid != 0)
                .ok_or("The watcher pause fixture requires a nonzero owner UID.")?;
            Mode::PauseStream(uid)
        }
        #[cfg(all(feature = "fixture-watcher-exchange", debug_assertions))]
        [arg, uid] if arg == "--stream-pause-live-exchange-fixture" => {
            let uid = uid
                .to_str()
                .and_then(|uid| uid.parse().ok())
                .filter(|uid| *uid != 0)
                .ok_or("The live watcher exchange fixture requires a nonzero owner UID.")?;
            Mode::PauseLiveExchange(uid)
        }
        #[cfg(all(feature = "fixture-watcher-resume", debug_assertions))]
        [arg, uid] if arg == "--stream-pause-resume-exchange-fixture" => {
            let uid = uid
                .to_str()
                .and_then(|uid| uid.parse().ok())
                .filter(|uid| *uid != 0 && *uid != u32::MAX)
                .ok_or(USAGE)?;
            Mode::PauseResumeExchange(uid)
        }
        #[cfg(all(feature = "fixture-watcher-exchange", debug_assertions))]
        [arg, uid, options @ ..] if arg == "--stream-pause-exchange-fixture" => {
            let uid = uid
                .to_str()
                .and_then(|uid| uid.parse().ok())
                .filter(|uid| *uid != 0)
                .ok_or("The watcher exchange fixture requires a nonzero owner UID.")?;
            let hold = match options {
                [] => false,
                [option] if option == "--hold-for-verifier" => true,
                _ => return Err(USAGE),
            };
            Mode::PauseExchange { uid, hold }
        }
        [arg, uid, gid, pid, instance, target, container] if arg == DIAGNOSE_PODMAN_STOPPED => {
            let uid = uid.to_str().and_then(|uid| uid.parse().ok()).ok_or(USAGE)?;
            Mode::DiagnosePodmanStopped(PodmanStopped {
                binding: StoppedBinding {
                    scope: Scope::Rootless(Runtime::Podman, uid),
                    instance: instance.to_str().ok_or(USAGE)?,
                    target: target.to_str().ok_or(USAGE)?,
                    container: container.to_str().ok_or(USAGE)?,
                },
                gid: gid.to_str().and_then(|gid| gid.parse().ok()).ok_or(USAGE)?,
                pid: pid.to_str().and_then(|pid| pid.parse().ok()).ok_or(USAGE)?,
            })
        }
        [options @ .., instance, target, container] => {
            let scope = match options {
                [arg] if arg == "--verify-stopped-binding" => Scope::Configured,
                [arg, engine] if arg == "--verify-rootful-stopped-binding" => {
                    Scope::Rootful(runtime(engine)?)
                }
                [arg, engine, owner] if arg == "--verify-rootless-stopped-binding" => {
                    rootless(engine, owner)?
                }
                _ => return Err(USAGE),
            };
            Mode::VerifyStopped(StoppedBinding {
                scope,
                instance: instance.to_str().ok_or(USAGE)?,
                target: target.to_str().ok_or(USAGE)?,
                container: container.to_str().ok_or(USAGE)?,
            })
        }
        _ => return Err(USAGE),
    })
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|arg| {
        #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
        if arg == VERIFY_PODMAN_PROFILE || arg == PREFLIGHT_PODMAN_PROFILE {
            return true;
        }
        arg == DIAGNOSE_PODMAN_STOPPED || arg == "--verify-inhibited-docker"
    }) {
        let accepted = mode(&args).is_ok_and(|mode| inventory::run(mode).is_ok());
        std::process::exit(i32::from(!accepted));
    }
    if args.first().is_some_and(|arg| arg == VERIFY_PODMAN_RUNNING) {
        let accepted = rustix::process::geteuid().is_root()
            && mode(&args).is_ok_and(|mode| inventory::run(mode).is_ok());
        std::process::exit(i32::from(!accepted));
    }
    if !rustix::process::geteuid().is_root() {
        return Err("Only a local administrator can inspect runtime endpoints.".into());
    }
    inventory::run(mode(&args)?)
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), String> {
    Err("Palladium container inventory requires Linux.".into())
}
