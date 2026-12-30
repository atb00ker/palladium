#[cfg(target_os = "linux")]
mod inventory;

#[cfg(target_os = "linux")]
fn mode(args: &[std::ffi::OsString]) -> Result<inventory::Mode<'_>, &'static str> {
    use crate::inventory::{Mode, Runtime, Scope, StoppedBinding};

    const USAGE: &str = "Usage: palladium-inventory [--watch | --stream | --verify-stopped-binding INSTANCE TARGET FULL_ID | --verify-rootful-stopped-binding (docker|podman) INSTANCE TARGET FULL_ID]";
    Ok(match args {
        [] => Mode::Once,
        [arg] if arg == "--watch" => Mode::Watch,
        [arg] if arg == "--stream" => Mode::Stream,
        [options @ .., instance, target, container] => {
            let scope = match options {
                [arg] if arg == "--verify-stopped-binding" => Scope::Configured,
                [arg, engine] if arg == "--verify-rootful-stopped-binding" => {
                    Scope::Rootful(match engine.to_str() {
                        Some("docker") => Runtime::Docker,
                        Some("podman") => Runtime::Podman,
                        _ => return Err(USAGE),
                    })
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
    if !rustix::process::geteuid().is_root() {
        return Err("Only a local administrator can inspect runtime endpoints.".into());
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    inventory::run(mode(&args)?)
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), String> {
    Err("Palladium container inventory requires Linux.".into())
}
