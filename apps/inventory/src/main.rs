#[cfg(target_os = "linux")]
mod inventory;

#[cfg(target_os = "linux")]
fn main() -> Result<(), String> {
    use crate::inventory::Mode;

    const USAGE: &str = "Usage: palladium-inventory [--watch | --stream | --verify-stopped-binding INSTANCE TARGET FULL_ID]";
    if !rustix::process::geteuid().is_root() {
        return Err("Only a local administrator can inspect runtime endpoints.".into());
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mode = match args.as_slice() {
        [] => Mode::Once,
        [arg] if arg == "--watch" => Mode::Watch,
        [arg] if arg == "--stream" => Mode::Stream,
        [arg, instance, target, container] if arg == "--verify-stopped-binding" => {
            Mode::VerifyStopped {
                instance: instance.to_str().ok_or(USAGE)?,
                target: target.to_str().ok_or(USAGE)?,
                container: container.to_str().ok_or(USAGE)?,
            }
        }
        _ => return Err(USAGE.into()),
    };
    inventory::run(mode)
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), String> {
    Err("Palladium container inventory requires Linux.".into())
}
