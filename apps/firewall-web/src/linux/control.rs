use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use nix::unistd::{Group, User};
use palladium_firewall::contract::v2::Grant;
use rustix::fd::AsFd;
use rustix::fs::{
    AtFlags, CWD, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags, flock, mkdirat, openat2,
    renameat_with, unlinkat,
};
use rustix::io::Errno;
use rustix::process::{Gid, Uid};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::linux::config::{CREDENTIALS, Config, GATE, root_file};
use crate::linux::credentials::{Credentials, Role, random_secret};

const SERVICE: &str = "palladium-firewall-web.service";
const ACCOUNT: &str = "palladium-web";
const CONFIG_DIRECTORY: &str = "/etc/palladium";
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
    let _lock = lock_configuration()
        .map_err(|error| format!("Cannot lock Web configuration in {CONFIG_DIRECTORY}: {error}"))?;
    if words == ["disable"] {
        super::disable_gate().map_err(|error| error.to_string())?;
        return systemctl(&["disable", "--now", SERVICE]);
    }
    let (uid, gid) = account()?;
    match words {
        ["enable" | "recover"] => enable(uid, gid, words == ["recover"]),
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

fn enable(uid: u32, gid: u32, recover: bool) -> Result<(), String> {
    require_traversal(Path::new(CONFIG_DIRECTORY), uid, gid)?;
    let config = Config::load()?;
    config.tls_acceptor()?;
    let directory = Path::new(GATE).parent().expect("fixed gate directory");
    let state_path = directory.parent().expect("fixed state directory");
    let state = ensure_parent(state_path, Uid::ROOT, Gid::from_raw(gid), 0o710)
        .map_err(|error| format!("Cannot prepare {}: {error}", state_path.display()))?;
    require_traversal(state_path, uid, gid)?;
    prepare_gate(&state, directory, gid).map_err(|error| error.to_string())?;

    if recover {
        issue("admin", Role::Administrator, gid).map_err(|error| error.to_string())?;
    }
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
    let directory = ensure_parent(Path::new(CONFIG_DIRECTORY), Uid::ROOT, Gid::ROOT, 0o711)?;
    let file = fs::File::from(openat2(
        &directory,
        ".firewall-web.lock",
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

fn open_directory(base: impl AsFd, path: &Path) -> io::Result<fs::File> {
    Ok(openat2(
        base,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?
    .into())
}

fn protect_parent(directory: &fs::File, owner: Uid) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if metadata.uid() != owner.as_raw() || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "The web parent directory must be owned and writable only by root.",
        ));
    }
    Ok(())
}

fn same_directory(base: &fs::File, name: &Path, directory: &fs::File) -> io::Result<bool> {
    let current = open_directory(base, name)?.metadata()?;
    let pinned = directory.metadata()?;
    Ok((current.dev(), current.ino()) == (pinned.dev(), pinned.ino()))
}

fn publish_parent(
    parent: &fs::File,
    name: &Path,
    owner: Uid,
    prepare: impl FnOnce(&fs::File) -> io::Result<()>,
) -> io::Result<fs::File> {
    let staging = format!(".palladium-web-parent-{}.pending", random_secret()?);
    let staging = Path::new(&staging);
    mkdirat(parent, staging, Mode::RWXU)?;
    let directory = open_directory(parent, staging)?;
    let discard = || {
        if same_directory(parent, staging, &directory).is_ok_and(|same| same) {
            let _ = unlinkat(parent, staging, AtFlags::REMOVEDIR);
        }
    };
    let prepared = (|| {
        protect_parent(&directory, owner)?;
        prepare(&directory)?;
        directory.sync_all()?;
        if !same_directory(parent, staging, &directory)? {
            return Err(io::Error::other(
                "The staged Web directory changed before publication.",
            ));
        }
        Ok(())
    })();
    if let Err(error) = prepared {
        discard();
        return Err(error);
    }
    match renameat_with(parent, staging, parent, name, RenameFlags::NOREPLACE) {
        Ok(()) => {
            if !same_directory(parent, name, &directory)? {
                return Err(io::Error::other("The published Web directory changed."));
            }
            parent.sync_all()?;
            Ok(directory)
        }
        Err(Errno::EXIST) => {
            discard();
            open_directory(parent, name)
        }
        Err(error) => {
            discard();
            Err(error.into())
        }
    }
}

fn ensure_parent(path: &Path, owner: Uid, gid: Gid, mode: u32) -> io::Result<fs::File> {
    let parent = open_directory(CWD, path.parent().expect("directory has a parent"))?;
    protect_parent(&parent, owner)?;
    let name = Path::new(path.file_name().expect("directory has a name"));
    let directory = match open_directory(&parent, name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            publish_parent(&parent, name, owner, |directory| {
                rustix::fs::fchown(directory, None, Some(gid))?;
                directory.set_permissions(fs::Permissions::from_mode(mode))
            })?
        }
        existing => existing?,
    };
    protect_parent(&directory, owner)?;
    Ok(directory)
}

fn require_traversal(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    // Let the kernel check search permission, including ACLs on the full path.
    let status = Command::new("/usr/bin/test")
        .args([Path::new("-x"), path])
        .uid(uid)
        .gid(gid)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("Cannot check Web access to {}: {error}", path.display()))?;
    if !status.success() {
        return Err(format!(
            "The {ACCOUNT} service account must be able to traverse {}.",
            path.display()
        ));
    }
    Ok(())
}

fn prepare_gate(state: &fs::File, path: &Path, gid: u32) -> io::Result<()> {
    let name = Path::new(path.file_name().expect("fixed gate name"));
    match mkdirat(state, name, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let gate = open_directory(state, name)?;
    if gate.metadata()?.uid() != 0 {
        return Err(io::Error::other(
            "The web activation directory must belong to root.",
        ));
    }
    rustix::fs::fchown(&gate, None, Some(Gid::from_raw(gid)))?;
    gate.set_permissions(fs::Permissions::from_mode(0o770))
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
    use std::fs;
    use std::io;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::Path;

    use palladium_firewall::contract::v2::Grant;
    use rustix::fs::CWD;
    use rustix::process::{getegid, geteuid};

    use crate::linux::control::{
        FileGrants, Principal, encode_grants, ensure_parent, open_directory, publish_parent,
    };

    #[test]
    fn new_web_parents_supply_only_the_requested_traversal() {
        let temporary = tempfile::tempdir().unwrap();
        for (name, mode) in [("configuration", 0o711), ("state", 0o710)] {
            let path = temporary.path().join(name);
            let directory = ensure_parent(&path, geteuid(), getegid(), mode).unwrap();
            let metadata = directory.metadata().unwrap();
            assert_eq!(metadata.permissions().mode() & 0o7777, mode);
            assert_eq!(
                (metadata.uid(), metadata.gid()),
                (geteuid().as_raw(), getegid().as_raw())
            );
        }
    }

    #[test]
    fn existing_private_web_parent_and_symlink_target_keep_their_permissions() {
        let temporary = tempfile::tempdir().unwrap();
        let private = temporary.path().join("private");
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        let before = fs::metadata(&private).unwrap();
        let directory = ensure_parent(&private, geteuid(), getegid(), 0o711).unwrap();
        let alias = temporary.path().join("alias");
        symlink(&private, &alias).unwrap();
        assert!(ensure_parent(&alias, geteuid(), getegid(), 0o710).is_err());
        let after = directory.metadata().unwrap();
        assert_eq!((after.ino(), after.gid()), (before.ino(), before.gid()));
        assert_eq!(after.permissions().mode() & 0o7777, 0o700);
    }

    #[test]
    fn failed_first_preparation_leaves_the_final_name_free_for_retry() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = open_directory(CWD, temporary.path()).unwrap();
        let name = Path::new("state");
        let path = temporary.path().join(name);
        let error = publish_parent(&parent, name, geteuid(), |directory| {
            assert!(!path.exists());
            directory.set_permissions(fs::Permissions::from_mode(0o710))?;
            Err(io::Error::other("injected preparation failure"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "injected preparation failure");
        assert_eq!(fs::read_dir(temporary.path()).unwrap().count(), 0);
        let directory = ensure_parent(&path, geteuid(), getegid(), 0o710).unwrap();
        assert_eq!(
            directory.metadata().unwrap().permissions().mode() & 0o7777,
            0o710
        );
    }

    #[test]
    fn losing_publication_keeps_the_concurrent_winners_inode_and_permissions() {
        let temporary = tempfile::tempdir().unwrap();
        let parent = open_directory(CWD, temporary.path()).unwrap();
        let name = Path::new("configuration");
        let path = temporary.path().join(name);
        let mut winner_inode = None;
        let directory = publish_parent(&parent, name, geteuid(), |staged| {
            assert!(!path.exists());
            staged.set_permissions(fs::Permissions::from_mode(0o711))?;
            let winner = std::thread::scope(|scope| {
                scope
                    .spawn(|| ensure_parent(&path, geteuid(), getegid(), 0o700))
                    .join()
                    .unwrap()
            })?;
            winner_inode = Some(winner.metadata()?.ino());
            Ok(())
        })
        .unwrap();
        let metadata = directory.metadata().unwrap();
        assert_eq!(Some(metadata.ino()), winner_inode);
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
        assert_eq!(fs::read_dir(temporary.path()).unwrap().count(), 1);
    }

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
