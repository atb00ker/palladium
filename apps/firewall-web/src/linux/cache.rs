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
        let value = |field: &str| {
            revisions[field]
                .as_str()
                .filter(|value| !value.is_empty())
                .map(Box::<str>::from)
        };
        let permissions = capabilities["permissions"].as_array()?;
        let granted = |grant| {
            permissions
                .iter()
                .any(|permission| permission.as_str() == Some(grant))
        };
        let status = || value("status_revision");
        let (resource, filter, revision) = match operation {
            v2::Operation::Status {} => {
                let activity = if granted("activity.read") {
                    Some(ActivityRevision {
                        generation: value("activity_generation")?,
                        sequence: value("activity_sequence")?,
                    })
                } else {
                    None
                };
                (
                    Resource::Status,
                    "status",
                    Revision::Status {
                        status: status()?,
                        activity,
                        inventory: if granted("policy.read") {
                            inventory_revision(revisions)?.map(Box::from)
                        } else {
                            None
                        },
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
                        inventory: inventory_revision(revisions)?.map(Box::from),
                    },
                )
            }
            _ => return None,
        };
        let projection = if granted("destinations.read") {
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

    pub fn matches_reply(&self, reply: &Value) -> bool {
        let matches = |field, expected: &str| reply[field].as_str() == Some(expected);
        match &self.revision {
            Revision::Status {
                status,
                activity,
                inventory,
            } => {
                matches("status_revision", status)
                    && inventory_revision(reply) == Some(inventory.as_deref())
                    && match activity {
                        Some(activity) => {
                            matches("activity_generation", &activity.generation)
                                && matches("activity_sequence", &activity.sequence)
                        }
                        None => {
                            reply.get("activity_generation").is_none()
                                && reply.get("activity_sequence").is_none()
                        }
                    }
            }
            Revision::Rules {
                rules,
                status,
                inventory,
            } => {
                matches("rules_revision", rules)
                    && matches("status_revision", status)
                    && inventory_revision(reply) == Some(inventory.as_deref())
            }
            Revision::Activity(_) => false,
        }
    }

    fn live(&self) -> Option<LiveRead<'_>> {
        LiveRead::verified(&self.key, &self.revision, &self.policy)
    }
}

fn inventory_revision(fields: &Value) -> Option<Option<&str>> {
    match fields.get("inventory_revision") {
        None | Some(Value::Null) => Some(None),
        Some(value) => value.as_str().filter(|value| !value.is_empty()).map(Some),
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
        let bytes = value
            .filter(|value| initial.matches_reply(value))
            .and_then(|value| serde_json::to_vec(value).ok());
        let result = if let Some((live, bytes)) = current.and_then(Versions::live).zip(bytes) {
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
    use palladium_firewall::cache::Projection;
    use palladium_firewall::contract::v2::{self, CachePolicy};
    use serde_json::{Value, json};

    use crate::linux::cache::{Cache, Read, Versions};
    use crate::linux::credentials::Role;

    fn capabilities(permissions: &[v2::Grant], revisions: Value) -> Value {
        json!({
            "device": "host",
            "grant_generation": "g1",
            "permissions": permissions,
            "cache": CachePolicy { generation: "c1".into(), ..CachePolicy::default() },
            "revisions": revisions,
        })
    }

    #[test]
    fn intermediate_inventory_reply_cancels_the_flight_even_after_inventory_returns() {
        let version = Versions::from_capabilities(
            &capabilities(
                &[v2::Grant::PolicyRead],
                json!({
                    "rules_revision": "r1", "status_revision": "s1", "inventory_revision": "a"
                }),
            ),
            "session",
            "reader",
            &v2::Operation::Workloads {},
        )
        .unwrap();
        let mut cache = Cache::default();
        let Read::Fetch(id) = cache.begin(&version, false) else {
            panic!("expected leader");
        };
        let Read::Wait(waiter) = cache.begin(&version, false) else {
            panic!("expected waiter");
        };
        let mut payload = json!({
            "rules_revision": "r1", "status_revision": "s1", "inventory_revision": "b",
            "workloads": []
        });
        assert!(!cache.finish(&version, &id, Some(&version), Some(&payload)));
        assert!(waiter.has_changed().is_err());
        assert!(waiter.borrow().is_none());

        let Read::Fetch(id) = cache.begin(&version, false) else {
            panic!("expected a fresh fetch after cancellation");
        };
        let Read::Wait(waiter) = cache.begin(&version, false) else {
            panic!("expected fresh waiter");
        };
        payload["inventory_revision"] = json!("a");
        assert!(cache.finish(&version, &id, Some(&version), Some(&payload)));
        let received = waiter.borrow().clone().unwrap();
        let Read::Hit(cached) = cache.begin(&version, false) else {
            panic!("expected the fresh result to be cached");
        };
        assert_eq!(cached, received);
        assert_eq!(serde_json::from_slice::<Value>(&cached).unwrap(), payload);
    }

    #[test]
    fn delayed_reply_is_rejected_by_leader_and_waiter_after_revision_change() {
        let version = |status| {
            Versions::from_capabilities(
                &capabilities(&[v2::Grant::StatusRead], json!({"status_revision": status})),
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
            Some(&json!({"on": true, "status_revision": "s1"}))
        ));
        assert!(waiter.borrow().is_none());
        assert!(matches!(cache.begin(&version("s2"), false), Read::Fetch(_)));
    }

    #[test]
    fn rules_and_workloads_require_their_present_markers_and_allow_unavailable_inventory() {
        let version = |operation: &v2::Operation, revisions| {
            Versions::from_capabilities(
                &capabilities(&[v2::Grant::PolicyRead], revisions),
                "session",
                "reader",
                operation,
            )
        };
        for operation in [v2::Operation::Rules {}, v2::Operation::Workloads {}] {
            let missing = json!({"rules_revision": "r1", "status_revision": "s1"});
            let mut null = missing.clone();
            null["inventory_revision"] = Value::Null;
            let mut malformed = missing.clone();
            malformed["inventory_revision"] = json!(1);
            let mut present = missing.clone();
            present["inventory_revision"] = json!("a");
            let no_inventory = version(&operation, missing.clone()).unwrap();
            assert!(no_inventory.matches_reply(&missing));
            assert!(no_inventory.matches_reply(&null));
            assert!(!no_inventory.matches_reply(&malformed));
            assert!(!no_inventory.matches_reply(&present));
            assert!(version(&operation, malformed).is_none());
            let with_inventory = version(&operation, present.clone()).unwrap();
            assert!(with_inventory.matches_reply(&present));
            assert!(!with_inventory.matches_reply(&missing));
            assert!(!with_inventory.matches_reply(&null));
            for field in ["rules_revision", "status_revision", "inventory_revision"] {
                let mut mismatch = present.clone();
                mismatch[field] = json!("different");
                assert!(!with_inventory.matches_reply(&mismatch));
                mismatch.as_object_mut().unwrap().remove(field);
                assert!(!with_inventory.matches_reply(&mismatch));
            }
        }
    }

    #[test]
    fn status_matches_activity_markers_only_for_the_authorized_projection() {
        let version = |permissions: &[v2::Grant], revisions| {
            Versions::from_capabilities(
                &capabilities(permissions, revisions),
                "session",
                "reader",
                &v2::Operation::Status {},
            )
        };
        let status = json!({"status_revision": "s1"});
        let activity = json!({
            "status_revision": "s1", "activity_sequence": "2", "activity_generation": "a1"
        });
        for (role, projection) in [
            (Role::Reader, Projection::Redacted),
            (Role::Administrator, Projection::Destinations),
        ] {
            let grants = role.grants();
            let authorized = version(&grants, activity.clone()).unwrap();
            assert!(authorized.key.projection == projection);
            assert!(authorized.matches_reply(&activity));
            assert!(!authorized.matches_reply(&status));
            for field in [
                "status_revision",
                "activity_sequence",
                "activity_generation",
            ] {
                let mut mismatch = activity.clone();
                mismatch[field] = json!("different");
                assert!(!authorized.matches_reply(&mismatch));
                mismatch.as_object_mut().unwrap().remove(field);
                assert!(version(&grants, mismatch.clone()).is_none());
                assert!(!authorized.matches_reply(&mismatch));
            }
        }
        let mut manage_only = status.clone();
        manage_only["activity_generation"] = json!("a1");
        let redacted = version(
            &[v2::Grant::StatusRead, v2::Grant::ActivityManage],
            manage_only,
        )
        .unwrap();
        assert!(redacted.matches_reply(&status));
        assert!(!redacted.matches_reply(&activity));
    }

    #[test]
    fn status_with_policy_read_requires_the_current_inventory_marker() {
        let status = json!({"status_revision": "s1"});
        let mut observed = status.clone();
        observed["inventory_revision"] = json!("inventory-a");
        let version = |grants, revisions| {
            Versions::from_capabilities(
                &capabilities(grants, revisions),
                "session",
                "reader",
                &v2::Operation::Status {},
            )
            .unwrap()
        };
        let authorized = version(
            &[v2::Grant::StatusRead, v2::Grant::PolicyRead],
            observed.clone(),
        );
        assert!(authorized.matches_reply(&observed));
        assert!(!authorized.matches_reply(&status));
        let redacted = version(&[v2::Grant::StatusRead], observed.clone());
        assert!(redacted.matches_reply(&status));
        assert!(!redacted.matches_reply(&observed));
        observed["inventory_revision"] = json!("inventory-b");
        assert!(!authorized.matches_reply(&observed));
    }
}
