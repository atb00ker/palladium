use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use palladium_firewall::contract::v2::Grant;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::linux::config::{CREDENTIALS, root_file};

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Administrator,
    Reader,
}

impl Role {
    pub fn grants(self) -> Vec<Grant> {
        let mut grants = vec![Grant::StatusRead, Grant::PolicyRead, Grant::ActivityRead];
        if self == Self::Administrator {
            grants.extend([
                Grant::DestinationsRead,
                Grant::PolicyManage,
                Grant::ActivityManage,
            ]);
        }
        grants
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub id: String,
    pub role: Role,
    pub digest: [u8; 32],
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub entries: Vec<Credential>,
}

impl Credentials {
    pub fn read() -> io::Result<Self> {
        let bytes = root_file(Path::new(CREDENTIALS), 64 * 1024)?;
        let credentials: Self = serde_json::from_slice(&bytes)?;
        let mut identities = std::collections::BTreeSet::new();
        if credentials.entries.len() > 64
            || !credentials.entries.iter().all(|entry| {
                valid_id(&entry.id)
                    && (entry.role == Role::Administrator) == (entry.id == "admin")
                    && identities.insert(&entry.id)
            })
        {
            return Err(io::Error::other(
                "Invalid local web credential configuration.",
            ));
        }
        Ok(credentials)
    }

    pub fn identify(&self, bearer: &str) -> Option<Credential> {
        let (id, secret) = bearer.split_once('.')?;
        if !valid_id(id) || !valid_secret(secret) {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
        self.entries
            .iter()
            .find(|entry| entry.id == id && bool::from(digest.ct_eq(&entry.digest)))
            .cloned()
    }

    pub fn contains(&self, credential: &Credential) -> bool {
        self.entries.iter().any(|entry| {
            entry.id == credential.id
                && entry.role == credential.role
                && bool::from(credential.digest.ct_eq(&entry.digest))
        })
    }

    pub fn issue(&mut self, id: &str, role: Role) -> io::Result<String> {
        if !valid_id(id) || (role == Role::Administrator) != (id == "admin") {
            return Err(io::Error::other("Enter a distinct local credential name."));
        }
        let secret = random_secret()?;
        self.entries.retain(|entry| entry.id != id);
        if self.entries.len() >= 64 {
            return Err(io::Error::other("Too many web credentials."));
        }
        self.entries.push(Credential {
            id: id.into(),
            role,
            digest: Sha256::digest(secret.as_bytes()).into(),
        });
        Ok(format!("{id}.{secret}"))
    }
}

pub fn random_secret() -> io::Result<String> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut value = String::with_capacity(64);
    for byte in bytes {
        write!(value, "{byte:02x}").map_err(io::Error::other)?;
    }
    Ok(value)
}

pub fn valid_secret(secret: &str) -> bool {
    secret.len() == 64
        && secret
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}
