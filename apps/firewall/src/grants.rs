use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nix::libc;
use palladium_firewall::contract::v2::Grant;
use serde::Deserialize;

const MAX_CONFIG: u64 = 64 * 1024;
const MAX_PRINCIPALS: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    principals: Vec<Principal>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Principal {
    uid: u32,
    grants: BTreeSet<Grant>,
}

type Principals = BTreeMap<u32, BTreeSet<Grant>>;

fn parse(config: &[u8]) -> io::Result<Principals> {
    let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);
    let config: Config = serde_json::from_slice(config)?;
    if config.version != 1 {
        return Err(invalid("unsupported firewall grant configuration version"));
    }
    if config.principals.len() > MAX_PRINCIPALS {
        return Err(invalid("too many firewall principals"));
    }
    let mut principals = BTreeMap::new();
    for principal in config.principals {
        if matches!(principal.uid, 0 | u32::MAX) {
            return Err(invalid("invalid UID for a scoped firewall principal"));
        }
        if principal.grants.is_empty() {
            return Err(invalid(
                "a scoped firewall principal must have at least one grant",
            ));
        }
        if principals.insert(principal.uid, principal.grants).is_some() {
            return Err(invalid("duplicate firewall principal UID"));
        }
    }
    Ok(principals)
}

fn read(path: &Path) -> io::Result<Principals> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Principals::new()),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the firewall grant file must be a root-owned regular file writable by root only",
        ));
    }
    let mut config = Vec::new();
    file.take(MAX_CONFIG + 1).read_to_end(&mut config)?;
    if config.len() as u64 > MAX_CONFIG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the firewall grant file exceeds 64 KiB",
        ));
    }
    parse(&config)
}

fn set_acl(socket: &Path, principals: &Principals) -> io::Result<()> {
    if !std::fs::symlink_metadata(socket)?.file_type().is_socket() {
        return Err(io::Error::other("the local firewall socket was replaced"));
    }
    let mut command = Command::new("/usr/bin/setfacl");
    if principals.is_empty() {
        command.arg("--remove-all");
    } else {
        let mut acl = String::from("user::rw-,group::rw-,mask::rw-,other::---");
        for uid in principals.keys() {
            use std::fmt::Write as _;
            write!(acl, ",user:{uid}:rw-").expect("writing to a String cannot fail");
        }
        command.arg("--set").arg(acl);
    }
    let status = command
        .arg("--")
        .arg(socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            "setfacl could not configure access to the firewall socket",
        ))
    }
}

pub struct Store {
    path: PathBuf,
    socket: PathBuf,
    principals: Principals,
    generation: u64,
    failed: bool,
}

impl Store {
    pub fn new(path: PathBuf, socket: PathBuf) -> Self {
        Self {
            path,
            socket,
            principals: Principals::new(),
            generation: 0,
            failed: false,
        }
    }

    pub fn refresh(&mut self, is_admin: impl Fn(u32) -> bool) {
        let desired = read(&self.path).and_then(|principals| {
            if self.failed || principals != self.principals {
                if principals.keys().copied().any(is_admin) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "a scoped firewall principal cannot also have firewall administrator access",
                    ));
                }
                set_acl(&self.socket, &principals)?;
            }
            Ok(principals)
        });
        let (principals, failed) = match desired {
            Ok(principals) => (principals, false),
            Err(error) => {
                if !self.failed {
                    tracing::warn!(%error, "firewall.grants.unavailable");
                }
                if !self.principals.is_empty() {
                    let _ = set_acl(&self.socket, &Principals::new());
                }
                (Principals::new(), true)
            }
        };
        if principals != self.principals || failed != self.failed {
            self.generation += 1;
            self.principals = principals;
            self.failed = failed;
        }
    }

    pub fn current_on_disk(&self) -> bool {
        !self.failed && read(&self.path).is_ok_and(|principals| principals == self.principals)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn grants_for(&self, uid: u32) -> Option<&BTreeSet<Grant>> {
        self.principals.get(&uid)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    #[test]
    fn rejects_ambiguous_or_unscoped_principals() {
        for config in [
            br#"{"version":1,"principals":[{"uid":0,"grants":["status.read"]}]}"#.as_slice(),
            br#"{"version":1,"principals":[{"uid":42,"grants":[]}]}"#,
            br#"{"version":1,"principals":[{"uid":42,"grants":["status.read"]},{"uid":42,"grants":["policy.manage"]}]}"#,
            br#"{"version":2,"principals":[]}"#,
        ] {
            assert!(parse(config).is_err());
        }
    }

    #[test]
    fn applies_named_users_to_a_unix_socket() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("control.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let principals = parse(
            br#"{"version":1,"principals":[{"uid":60001,"grants":["status.read"]},{"uid":60000,"grants":["activity.read"]}]}"#,
        )
        .unwrap();
        set_acl(&socket, &principals).unwrap();
        assert_eq!(std::fs::metadata(&socket).unwrap().mode() & 0o777, 0o660);
        set_acl(&socket, &Principals::new()).unwrap();
    }
}
