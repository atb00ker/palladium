#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    if let Err(error) = linux::run(std::env::args().skip(1).collect()) {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), "palladium-firewall-web: {error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
