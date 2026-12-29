#[cfg(target_os = "linux")]
mod inventory;

#[cfg(target_os = "linux")]
fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let watch = match args.as_slice() {
        [] => false,
        [arg] if arg == "--watch" => true,
        _ => return Err("Usage: palladium-inventory [--watch]".into()),
    };
    if !rustix::process::geteuid().is_root() {
        return Err("Only a local administrator can inspect runtime endpoints.".into());
    }
    inventory::diagnose(watch)
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<(), String> {
    Err("Palladium container inventory requires Linux.".into())
}
