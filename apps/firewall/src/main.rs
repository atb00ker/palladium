#[cfg(any(target_os = "linux", windows))]
mod activity;
#[cfg(target_os = "linux")]
mod api;
#[cfg(target_os = "linux")]
mod apps;
#[cfg(any(target_os = "linux", windows))]
mod cli;
#[cfg(target_os = "linux")]
mod control;
#[cfg(target_os = "linux")]
mod daemon;
#[cfg(target_os = "linux")]
mod grants;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "linux")]
mod ruleset;
#[cfg(target_os = "linux")]
mod sessions;
#[cfg(target_os = "linux")]
mod site;
#[cfg(target_os = "linux")]
mod state;
#[cfg(target_os = "linux")]
mod system;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match linux::run(std::env::args().skip(1).collect()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            cli::complain(&format!("palladium-firewalld: {error}"));
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match windows::run(std::env::args().skip(1).collect()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            cli::complain(&format!("palladium-firewalld: {error}"));
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
