use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use nix::unistd::{Group, User};
use palladium_firewall::contract::v2::Grant;
use rustix::fs::{CWD, FlockOperation, Mode, OFlags, ResolveFlags, flock, openat2};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::linux::config::{CREDENTIALS, Config, GATE, root_file};
use crate::linux::credentials::{Credentials, Role};

const SERVICE: &str = "palladium-firewall-web.service";
const ACCOUNT: &str = "palladium-web";
const GRANTS: &str = "/etc/palladium/firewall-grants.json";
const MAX_GRANTS_BYTES: u64 = 64 * 1024;
const MAX_PRINCIPALS: usize = 128;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FileGrants {
    version: u8,
    principals: Vec<Principal>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Principal {
    uid: u32,
    grants: Vec<Grant>,
}

pub fn command(words: &[&str]) -> Result<(), String> {
    if !nix::unistd::geteuid().is_root() {
        return Err("Run this configuration command as root.".into());
    }
    match words {
        ["status"] => {
            let enabled = match root_file(Path::new(GATE), 32) {
                Ok(bytes) if bytes == b"enabled\n" => true,
                Ok(_) => return Err("The web activation marker is invalid.".into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                Err(error) => return Err(error.to_string()),
            };
            let running = Command::new("/usr/bin/systemctl")
                .args(["is-active", "--quiet", SERVICE])
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
            let state = match (enabled, running) {
                (true, true) => "enabled and running",
                (true, false) => "enabled and stopped",
                (false, _) => "disabled",
            };
            return writeln!(io::stdout().lock(), "{state}").map_err(|error| error.to_string());
        }
        ["enable" | "disable" | "recover"] | ["grant-reader" | "revoke-reader", _] => {}
        _ => return Err("Usage: palladium-firewall-web enable|status|disable|recover|grant-reader <name>|revoke-reader <name>".into()),
    }
    let _lock = lock_configuration().map_err(|error| error.to_string())?;
    if words == ["disable"] {
        super::disable_gate().map_err(|error| error.to_string())?;
        return systemctl(&["disable", "--now", SERVICE]);
    }
    let (_, gid) = account()?;
    match words {
        ["enable"] => enable(gid),
        ["recover"] => {
            issue("admin", Role::Administrator, gid).map_err(|error| error.to_string())?;
            enable(gid)
        }
        ["grant-reader", id] => issue(id, Role::Reader, gid).map_err(|error| error.to_string()),
        ["revoke-reader", id] => {
            let mut store = read_credentials().map_err(|error| error.to_string())?;
            store
                .entries
                .retain(|entry| entry.id != *id || entry.role != Role::Reader);
            store_credentials(&store, gid).map_err(|error| error.to_string())
        }
        _ => unreachable!("checked command shape"),
    }
}

fn enable(gid: u32) -> Result<(), String> {
    let config = Config::load()?;
    config.tls_acceptor()?;
    let (uid, _) = account()?;
    let directory = Path::new(GATE).parent().expect("fixed gate directory");
    fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    for path in [
        directory,
        directory.parent().expect("fixed state directory"),
    ] {
        let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
        if !metadata.is_dir() || metadata.uid() != 0 {
            return Err("The web activation directory must belong to root.".into());
        }
    }
    let directory_handle = fs::File::open(directory).map_err(|error| error.to_string())?;
    rustix::fs::fchown(
        &directory_handle,
        None,
        Some(rustix::process::Gid::from_raw(gid)),
    )
    .map_err(|error| error.to_string())?;
    directory_handle
        .set_permissions(fs::Permissions::from_mode(0o770))
        .map_err(|error| error.to_string())?;

    register_grants(uid)?;
    if !read_credentials()
        .map_err(|error| error.to_string())?
        .entries
        .iter()
        .any(|entry| entry.role == Role::Administrator)
    {
        issue("admin", Role::Administrator, gid).map_err(|error| error.to_string())?;
    }
    store(Path::new(GATE), b"enabled\n", 0o644, 0).map_err(|error| error.to_string())?;
    if let Err(error) = systemctl(&["enable", "--now", SERVICE]) {
        let _ = super::disable_gate();
        return Err(error);
    }
    writeln!(
        io::stdout().lock(),
        "Palladium web access is enabled at {}{}/",
        config.origin,
        config.base
    )
    .map_err(|error| error.to_string())
}

fn register_grants(uid: u32) -> Result<(), String> {
    let path = Path::new(GRANTS);
    let mut store_data = match root_file(path, MAX_GRANTS_BYTES) {
        Ok(bytes) => {
            serde_json::from_slice::<FileGrants>(&bytes).map_err(|error| error.to_string())?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => FileGrants {
            version: 1,
            principals: Vec::new(),
        },
        Err(error) => return Err(error.to_string()),
    };
    validate_grants(&store_data)?;
    let grants = Role::Administrator.grants();
    if store_data
        .principals
        .iter()
        .any(|principal| principal.uid == uid && principal.grants == grants)
    {
        return Ok(());
    }
    store_data
        .principals
        .retain(|principal| principal.uid != uid);
    store_data.principals.push(Principal { uid, grants });
    let bytes = encode_grants(&store_data)?;
    store(path, &bytes, 0o600, 0).map_err(|error| error.to_string())
}

fn validate_grants(config: &FileGrants) -> Result<(), String> {
    let mut ids = std::collections::BTreeSet::new();
    if config.version != 1
        || config.principals.len() > MAX_PRINCIPALS
        || config.principals.iter().any(|principal| {
            matches!(principal.uid, 0 | u32::MAX)
                || principal.grants.is_empty()
                || !ids.insert(principal.uid)
        })
    {
        return Err("The firewall grants file has invalid or too many principals.".into());
    }
    Ok(())
}

fn encode_grants(config: &FileGrants) -> Result<Vec<u8>, String> {
    validate_grants(config)?;
    let bytes = serde_json::to_vec_pretty(config).map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_GRANTS_BYTES {
        return Err("The firewall grants file would exceed 64 KiB.".into());
    }
    Ok(bytes)
}

fn lock_configuration() -> io::Result<fs::File> {
    let directory = Path::new("/etc/palladium");
    fs::create_dir_all(directory)?;
    let metadata = fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "The configuration directory must be writable only by root.",
        ));
    }
    let file = fs::File::from(openat2(
        CWD,
        directory.join(".firewall-web.lock"),
        OFlags::CREATE | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "The web configuration lock must be accessible only to root.",
        ));
    }
    flock(&file, FlockOperation::LockExclusive)?;
    Ok(file)
}

fn issue(id: &str, role: Role, gid: u32) -> io::Result<()> {
    let mut credentials = read_credentials()?;
    let token = credentials.issue(id, role)?;
    store_credentials(&credentials, gid)?;
    writeln!(io::stdout().lock(), "{token}")
}

fn read_credentials() -> io::Result<Credentials> {
    match Credentials::read() {
        Ok(credentials) => Ok(credentials),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Credentials::default()),
        Err(error) => Err(error),
    }
}

fn store_credentials(credentials: &Credentials, gid: u32) -> io::Result<()> {
    store(
        Path::new(CREDENTIALS),
        &serde_json::to_vec_pretty(credentials)?,
        0o640,
        gid,
    )
}

fn store(path: &Path, bytes: &[u8], mode: u32, gid: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Missing configuration directory."))?;
    fs::create_dir_all(parent)?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir() || parent_metadata.uid() != 0 {
        return Err(io::Error::other(
            "Configuration directory must belong to root.",
        ));
    }
    let mut staged = NamedTempFile::new_in(parent)?;
    staged.write_all(bytes)?;
    rustix::fs::fchown(
        staged.as_file(),
        None,
        Some(rustix::process::Gid::from_raw(gid)),
    )?;
    staged
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    fs::File::open(parent)?.sync_all()
}

fn account() -> Result<(u32, u32), String> {
    let user = User::from_name(ACCOUNT)
        .ok()
        .flatten()
        .ok_or("Install the Palladium web service user first.")?;
    let group = Group::from_name(ACCOUNT)
        .ok()
        .flatten()
        .ok_or("Install the Palladium web service group first.")?;
    let name = std::ffi::CString::new(ACCOUNT).expect("fixed service account");
    let groups = nix::unistd::getgrouplist(&name, group.gid).map_err(|error| error.to_string())?;
    if user.uid.is_root()
        || group.gid.as_raw() == 0
        || user.gid != group.gid
        || groups.into_iter().any(|gid| gid != group.gid)
    {
        return Err(
            "The web account must be unprivileged and have no supplementary groups.".into(),
        );
    }
    Ok((user.uid.as_raw(), group.gid.as_raw()))
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let status = Command::new("/usr/bin/systemctl")
        .args(args)
        .status()
        .map_err(|error| error.to_string())?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| "Could not change the web service. Inspect its local systemd status.".into())
}

#[cfg(test)]
mod tests {
    use palladium_firewall::contract::v2::Grant;

    use crate::linux::control::{FileGrants, Principal, encode_grants};

    #[test]
    fn rejects_a_registration_that_would_overflow_the_daemon_acl() {
        let config = FileGrants {
            version: 1,
            principals: (1..=129)
                .map(|uid| Principal {
                    uid,
                    grants: vec![Grant::StatusRead],
                })
                .collect(),
        };
        assert!(encode_grants(&config).is_err());
    }
}
