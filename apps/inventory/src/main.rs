#[cfg(target_os = "linux")]
mod inventory;

#[cfg(target_os = "linux")]
fn main() -> Result<(), String> {
    use crate::inventory::Mode;

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mode = match args.as_slice() {
        [] => Mode::Once,
        [arg] if arg == "--watch" => Mode::Watch,
        [arg] if arg == "--stream" => Mode::Stream,
        _ => return Err("Usage: palladium-inventory [--watch | --stream]".into()),
    };
    if !rustix::process::geteuid().is_root() {
        return Err("Only a local administrator can inspect runtime endpoints.".into());
    }
    inventory::run(mode)
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), String> {
    Err("Palladium container inventory requires Linux.".into())
}
