use std::collections::{BTreeMap, BTreeSet};

use palladium_firewall::contract::v2::Grant;
use std::time::{Duration, Instant};
use std::{fs, io};

const MAX_SESSIONS: usize = 1024;
const MAX_PER_UID: usize = 64;
const LIFETIME: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Principal {
    pub uid: u32,
    pub grant_generation: Option<u64>,
}

struct Session {
    owner: Principal,
    expires: Instant,
    grants: Option<BTreeSet<Grant>>,
    remote_only: bool,
}

#[derive(Default)]
pub struct Sessions {
    live: BTreeMap<String, Session>,
}

pub fn new_token() -> io::Result<String> {
    fs::read_to_string("/proc/sys/kernel/random/uuid").map(|id| id.trim().to_owned())
}

impl Sessions {
    pub fn open(
        &mut self,
        owner: Principal,
        current_generation: u64,
        now: Instant,
        grants: Option<BTreeSet<Grant>>,
        remote_only: bool,
    ) -> Result<String, String> {
        self.live.retain(|_, session| {
            session.expires > now
                && session
                    .owner
                    .grant_generation
                    .is_none_or(|generation| generation == current_generation)
        });
        if self.live.len() >= MAX_SESSIONS
            || self
                .live
                .values()
                .filter(|session| session.owner.uid == owner.uid)
                .count()
                >= MAX_PER_UID
        {
            return Err("The service has reached its limit for local firewall sessions.".into());
        }
        let token = new_token()
            .map_err(|error| format!("Cannot create a local firewall session: {error}"))?;
        if self.live.contains_key(&token) {
            return Err("Could not allocate a unique firewall session.".into());
        }
        self.live.insert(
            token.clone(),
            Session {
                owner,
                expires: now + LIFETIME,
                grants,
                remote_only,
            },
        );
        Ok(token)
    }

    pub fn valid_for(&self, token: &str, owner: Principal, now: Instant) -> bool {
        self.live
            .get(token)
            .is_some_and(|session| session.owner == owner && session.expires > now)
    }

    pub fn remote_only(&self, token: &str) -> bool {
        self.live
            .get(token)
            .is_some_and(|session| session.remote_only)
    }

    pub fn effective(
        &self,
        token: &str,
        owner: Principal,
        now: Instant,
        current: &BTreeSet<Grant>,
    ) -> Option<BTreeSet<Grant>> {
        let session = self.live.get(token)?;
        if session.owner != owner || session.expires <= now {
            return None;
        }
        Some(session.grants.as_ref().map_or_else(
            || current.clone(),
            |grants| current.intersection(grants).copied().collect(),
        ))
    }

    pub fn permits(&self, token: &str, owner: Principal, now: Instant, grant: Grant) -> bool {
        self.live.get(token).is_some_and(|session| {
            session.owner == owner
                && session.expires > now
                && session
                    .grants
                    .as_ref()
                    .is_none_or(|grants| grants.contains(&grant))
        })
    }

    pub fn close(&mut self, token: &str, owner: Principal, now: Instant) -> bool {
        self.valid_for(token, owner, now) && self.live.remove(token).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_bind_to_the_uid_grant_generation_and_expiry() {
        let now = Instant::now();
        let owner = Principal {
            uid: 1201,
            grant_generation: Some(1),
        };
        let mut sessions = Sessions::default();
        let token = sessions.open(owner, 1, now, None, false).unwrap();
        assert!(sessions.valid_for(&token, owner, now));
        assert!(!sessions.valid_for(&token, Principal { uid: 1202, ..owner }, now));
        assert!(!sessions.valid_for(
            &token,
            Principal {
                grant_generation: Some(2),
                ..owner
            },
            now
        ));
        assert!(!sessions.valid_for(&token, owner, now + LIFETIME));
        assert!(sessions.close(&token, owner, now));
        assert!(!sessions.valid_for(&token, owner, now));
    }
}
