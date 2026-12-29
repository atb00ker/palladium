use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use palladium_firewall::cache::{
    ActivityRevision, Begin, FlightId, Invalidate, LiveRead, Projection, ReadCache, ReadKey,
    ReadMode, Resource, Revision, Scope,
};
use palladium_firewall::contract::v2::{self, CachePolicy};
use serde_json::Value;
use tokio::sync::watch;

type Payload = Arc<[u8]>;

pub struct Cache {
    reads: ReadCache,
    flights: HashMap<FlightId, (Instant, watch::Sender<Option<Payload>>)>,
}

#[derive(PartialEq, Eq)]
pub struct Versions {
    pub key: ReadKey,
    pub revision: Revision,
    pub policy: CachePolicy,
}

pub enum Read {
    Direct,
    Hit(Payload),
    Wait(watch::Receiver<Option<Payload>>),
    Fetch(FlightId),
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            reads: ReadCache::new(64 * 1024 * 1024),
            flights: HashMap::new(),
        }
    }
}

impl Versions {
    pub fn from_capabilities(
        capabilities: &Value,
        session: &str,
        principal: &str,
        operation: &v2::Operation,
    ) -> Option<Self> {
        let policy: CachePolicy =
            serde_json::from_value(capabilities.get("cache")?.clone()).ok()?;
        let revisions = &capabilities["revisions"];
        let value = |field: &str| revisions[field].as_str().map(Box::<str>::from);
        let status = || value("status_revision");
        let (resource, filter, revision) = match operation {
            v2::Operation::Status {} => {
                let activity = value("activity_sequence")
                    .zip(value("activity_generation"))
                    .map(|(sequence, generation)| ActivityRevision {
                        generation,
                        sequence,
                    });
                (
                    Resource::Status,
                    "status",
                    Revision::Status {
                        status: status()?,
                        activity,
                    },
                )
            }
            v2::Operation::Rules {} | v2::Operation::Workloads {} => {
                let label = if matches!(operation, v2::Operation::Rules {}) {
                    "rules"
                } else {
                    "workloads"
                };
                (
                    Resource::Rules,
                    label,
                    Revision::Rules {
                        rules: value("rules_revision")?,
                        status: status()?,
                        inventory: value("inventory_revision"),
                    },
                )
            }
            _ => return None,
        };
        let permissions = capabilities["permissions"].as_array()?;
        let projection = if permissions
            .iter()
            .any(|grant| grant.as_str() == Some("destinations.read"))
        {
            Projection::Destinations
        } else {
            Projection::Redacted
        };
        let key = ReadKey {
            scope: Scope {
                device: capabilities["device"].as_str()?.into(),
                session: session.into(),
                principal: principal.into(),
                grant_generation: capabilities["grant_generation"].as_str()?.into(),
                cache_generation: policy.generation.as_str().into(),
            },
            resource,
            projection,
            filter: Some(filter.into()),
            page: None,
        };
        Some(Self {
            key,
            revision,
            policy,
        })
    }

    fn live(&self) -> Option<LiveRead<'_>> {
        LiveRead::verified(&self.key, &self.revision, &self.policy)
    }
}

impl Cache {
    pub fn begin(&mut self, versions: &Versions, refresh: bool) -> Read {
        let Some(live) = versions.live() else {
            return Read::Direct;
        };
        let mode = if refresh {
            ReadMode::Refresh
        } else {
            ReadMode::PreferCache
        };
        match self.reads.begin(live, mode, Instant::now()) {
            Begin::Bypass => Read::Direct,
            Begin::Hit(value) => Read::Hit(value),
            Begin::InFlight(flight) => self
                .flights
                .get(&flight.id)
                .map_or(Read::Direct, |(_, sender)| Read::Wait(sender.subscribe())),
            Begin::Fetch(flight) => {
                self.flights.insert(
                    flight.id.clone(),
                    (flight.expires_at, watch::channel(None).0),
                );
                Read::Fetch(flight.id)
            }
        }
    }

    pub fn finish(
        &mut self,
        initial: &Versions,
        id: &FlightId,
        current: Option<&Versions>,
        value: Option<&Value>,
    ) -> bool {
        let result = if let Some((live, bytes)) = current
            .and_then(Versions::live)
            .zip(value.and_then(|value| serde_json::to_vec(value).ok()))
        {
            self.reads
                .finish(&initial.key, id, live, bytes, Instant::now())
        } else {
            self.reads.cancel(&initial.key, id);
            None
        };
        let accepted = result.is_some();
        if let Some((_, sender)) = self.flights.remove(id) {
            sender.send_replace(result);
        }
        accepted
    }

    pub fn invalidate(&mut self) {
        self.reads.invalidate(Invalidate::All);
        self.flights.clear();
    }

    pub fn expire(&mut self) {
        let now = Instant::now();
        self.reads.invalidate(Invalidate::Expired(now));
        self.flights.retain(|_, (expiry, _)| *expiry > now);
    }
}

#[cfg(test)]
mod tests {
    use palladium_firewall::contract::v2::{self, CachePolicy};
    use serde_json::json;

    use crate::linux::cache::{Cache, Read, Versions};

    #[test]
    fn delayed_reply_is_rejected_by_leader_and_waiter_after_revision_change() {
        let version = |status| {
            Versions::from_capabilities(
                &json!({
                    "device": "host",
                    "grant_generation": "g1",
                    "permissions": ["status.read"],
                    "cache": CachePolicy { generation: "c1".into(), ..CachePolicy::default() },
                    "revisions": {"status_revision": status}
                }),
                "session",
                "reader",
                &v2::Operation::Status {},
            )
            .expect("valid status cache scope")
        };
        let initial = version("s1");
        let mut cache = Cache::default();
        let Read::Fetch(id) = cache.begin(&initial, false) else {
            panic!("expected leader");
        };
        let Read::Wait(waiter) = cache.begin(&initial, false) else {
            panic!("expected waiter");
        };
        assert!(!cache.finish(
            &initial,
            &id,
            Some(&version("s2")),
            Some(&json!({"on": true}))
        ));
        assert!(waiter.borrow().is_none());
        assert!(matches!(cache.begin(&version("s2"), false), Read::Fetch(_)));
    }
}
