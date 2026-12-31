//! Linux entry points. The system service opens only fixed, administrator-owned paths.

use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::Uid;
use palladium_firewall::contract::{RuleBackup, v2};
use palladium_firewall::image_policy::MigrationInput;
use palladium_firewall::policy::PolicyVersion;
use palladium_firewall::rules::Rules;

use crate::{apps, cli, control, daemon, system};

const SERVICE: &str = "palladium-firewalld.service";
const SOCKET: &str = "/run/palladium/firewall.sock";

pub fn run(args: Vec<String>) -> Result<(), String> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["daemon", options @ ..] => {
            require_root()?;
            tracing_subscriber::fmt()
                .with_writer(io::stderr)
                .with_max_level(tracing::Level::INFO)
                .init();
            daemon::run(daemon_options(options)?)
        }
        ["enable"] => {
            require_root()?;
            service(&["enable", "--now", SERVICE])?;
            let status = firewall_call(&control::Request::Status)?;
            let status: control::Status =
                serde_json::from_value(status).map_err(|error| error.to_string())?;
            if !status.on {
                return cli::firewall(&["on".into()], firewall_call);
            }
            Ok(())
        }
        ["disable"] => {
            require_root()?;
            service(&["disable", "--now", SERVICE])?;
            system::remove_table()
        }
        ["cleanup"] => {
            require_root()?;
            system::remove_table()
        }
        ["export"] => export_rules(),
        ["preview-image-policy", source] => {
            let input: MigrationInput = cli::read_document(source)?;
            let preview = input.preview()?;
            cli::say(&serde_json::to_string_pretty(&preview).map_err(|error| error.to_string())?);
            Ok(())
        }
        ["api"] => {
            let request = control::cli_request(io::stdin().lock())?;
            control::call_versioned(firewall_stream()?, &request, io::stdout().lock())
        }
        ["run", app, "--", command @ ..] if !command.is_empty() => run_application(app, command),
        _ => cli::firewall(&args, firewall_call),
    }
}

fn export_rules() -> Result<(), String> {
    let mut output = Vec::new();
    let result = control::call_versioned(
        firewall_stream()?,
        &v2::Operation::Export {}.into(),
        &mut output,
    );
    let response: serde_json::Value = serde_json::from_slice(&output)
        .map_err(|error| result.err().unwrap_or_else(|| error.to_string()))?;
    if response["ok"] == false && response["error"].is_string() {
        // Older daemons answer a versioned request with an unversioned error.
        return cli::firewall(&["export".into()], firewall_call);
    }
    let backup = serde_json::from_value::<v2::Reply<v2::Backup>>(response)
        .map_err(|error| error.to_string())?
        .into_result()
        .map_err(|error| error.message)?;
    let document = if backup.policy.version == PolicyVersion::V1
        && backup.containers.is_empty()
        && backup.image_policy.is_none()
    {
        serde_json::to_string_pretty(&RuleBackup {
            version: RuleBackup::VERSION,
            rules: Rules {
                apps: backup.policy.apps,
            },
        })
    } else {
        serde_json::to_string_pretty(&backup)
    };
    cli::say(&document.map_err(|error| error.to_string())?);
    Ok(())
}

fn firewall_call(request: &control::Request) -> Result<serde_json::Value, String> {
    control::call(firewall_stream()?, request)
}

fn firewall_stream() -> Result<UnixStream, String> {
    let path = std::env::var_os("PALLADIUM_FIREWALL_SOCKET")
        .map_or_else(|| PathBuf::from(SOCKET), PathBuf::from);
    let stream = UnixStream::connect(path).map_err(|error| {
        format!("Cannot reach the firewall service ({error}). Check that it is enabled and that your account belongs to the palladium group.")
    })?;
    let credentials = getsockopt(&stream, PeerCredentials).map_err(|error| error.to_string())?;
    if credentials.uid() != 0 {
        return Err("The firewall socket does not belong to the system service.".into());
    }
    let timeout = Some(Duration::from_secs(12));
    stream
        .set_read_timeout(timeout)
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(timeout)
        .map_err(|error| error.to_string())?;
    Ok(stream)
}

fn daemon_options(words: &[&str]) -> Result<daemon::Options, String> {
    let mut options = daemon::Options::default();
    let mut pairs = words.chunks_exact(2);
    for pair in &mut pairs {
        let [key, value] = pair else {
            unreachable!("chunks_exact yields two values");
        };
        match *key {
            // Used in isolated tests. Packaged units always use defaults.
            "--rules" => options.firewall.rules = PathBuf::from(value),
            "--state" => options.firewall.state = PathBuf::from(value),
            "--socket" => options.socket = PathBuf::from(value),
            "--grants" => options.grants = PathBuf::from(value),
            "--host-control" => options.host_control = PathBuf::from(value),
            "--confirm-seconds" => {
                let seconds = value.parse::<u64>().map_err(|error| error.to_string())?;
                if seconds == 0 || seconds > 60 {
                    return Err("Confirmation time must be between 1 and 60 seconds.".into());
                }
                options.firewall.confirm = Duration::from_secs(seconds);
            }
            _ => return Err(format!("Unknown daemon option: {key}")),
        }
    }
    if !pairs.remainder().is_empty() {
        return Err("Missing daemon option value.".into());
    }
    Ok(options)
}

fn require_root() -> Result<(), String> {
    if Uid::effective().is_root() {
        Ok(())
    } else {
        Err("Only an administrator can manage the firewall service.".into())
    }
}

fn service(options: &[&str]) -> Result<(), String> {
    let status = Command::new("/usr/bin/systemctl")
        .args(options)
        .status()
        .map_err(|error| error.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("systemctl failed ({status})."))
    }
}

fn run_application(app: &str, command: &[&str]) -> Result<(), String> {
    if !palladium_firewall::rules::valid_application(app) {
        return Err("Choose a desktop application ID or an absolute executable path.".into());
    }
    let unit = format!(
        "app-palladium-{}-{}.scope",
        apps::escape(app),
        std::process::id()
    );
    let error = Command::new("/usr/bin/systemd-run")
        .args([
            "--user",
            "--scope",
            "--collect",
            "--quiet",
            "--unit",
            &unit,
            "--",
        ])
        .args(command)
        .exec();
    Err(format!("Cannot start the application scope: {error}"))
}

pub fn notify_ready() -> io::Result<()> {
    let Some(address) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    use std::os::unix::ffi::OsStrExt;
    let address = if let Some(name) = address.as_os_str().as_bytes().strip_prefix(b"@") {
        SocketAddr::from_abstract_name(name)?
    } else {
        SocketAddr::from_pathname(address)?
    };
    UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    Ok(())
}
