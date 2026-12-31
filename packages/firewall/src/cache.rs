//! Volatile read results for a verified live firewall session. The transport checks
//! connectivity, permissions, and revisions before both lookup and delivery. It owns
//! network calls and the waiters for each coalesced read. Use `invalidate` on access
//! loss, disconnect, restart, or a change that invalidates a read. Writes go directly
//! to the device under their own live authorization.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::mem::size_of;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::contract::v2::CachePolicy;

const MEBIBYTE: usize = 1024 * 1024;
// Charge a whole map node and allocation overhead per entry. Key strings are boxed
// and values use Arc slices, so unused caller allocation capacity is never retained.
const NODE_SLOTS: usize = 16;
const ALLOCATION_RESERVE: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resource {
    Status,
    Rules,
    Activity,
}

impl Resource {
    fn ttl(self, policy: &CachePolicy) -> Duration {
        Duration::from_secs(match self {
            Self::Status => policy.status_ttl_seconds,
            Self::Rules => policy.rules_ttl_seconds,
            Self::Activity => policy.activity_ttl_seconds,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Projection {
    Redacted,
    Destinations,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope {
    pub device: Box<str>,
    pub session: Box<str>,
    pub principal: Box<str>,
    pub grant_generation: Box<str>,
    pub cache_generation: Box<str>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReadKey {
    pub scope: Scope,
    pub resource: Resource,
    pub projection: Projection,
    /// Canonical filter and other read parameters supplied by the transport.
    pub filter: Option<Box<str>>,
    /// Identifies the page or cursor, including its limit when applicable.
    pub page: Option<Box<str>>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ActivityRevision {
    pub generation: Box<str>,
    pub sequence: Box<str>,
}

impl ActivityRevision {
    fn valid(&self) -> bool {
        !self.generation.is_empty() && !self.sequence.is_empty()
    }

    fn bytes(&self) -> usize {
        self.generation.len().saturating_add(self.sequence.len())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Revision {
    Status {
        status: Box<str>,
        /// The Status projection includes Activity versions for authorized callers.
        activity: Option<ActivityRevision>,
        inventory: Option<Box<str>>,
    },
    Rules {
        rules: Box<str>,
        status: Box<str>,
        inventory: Option<Box<str>>,
    },
    Activity(ActivityRevision),
}

impl Revision {
    fn applies_to(&self, resource: Resource) -> bool {
        match (self, resource) {
            (
                Self::Status {
                    status,
                    activity,
                    inventory,
                },
                Resource::Status,
            ) => {
                !status.is_empty()
                    && activity.as_ref().is_none_or(ActivityRevision::valid)
                    && inventory.as_ref().is_none_or(|value| !value.is_empty())
            }
            (
                Self::Rules {
                    rules,
                    status,
                    inventory,
                },
                Resource::Rules,
            ) => {
                !rules.is_empty()
                    && !status.is_empty()
                    && inventory.as_ref().is_none_or(|value| !value.is_empty())
            }
            (Self::Activity(activity), Resource::Activity) => activity.valid(),
            _ => false,
        }
    }

    fn bytes(&self) -> usize {
        match self {
            Self::Status {
                status,
                activity,
                inventory,
            } => status
                .len()
                .saturating_add(activity.as_ref().map_or(0, ActivityRevision::bytes))
                .saturating_add(inventory.as_ref().map_or(0, |value| value.len())),
            Self::Rules {
                rules,
                status,
                inventory,
            } => rules
                .len()
                .saturating_add(status.len())
                .saturating_add(inventory.as_ref().map_or(0, |value| value.len())),
            Self::Activity(activity) => activity.bytes(),
        }
    }

    // Different resources and grants can expose different version markers.
    // Compare every marker that the two projections share.
    fn compatible_with(&self, current: &Self) -> bool {
        fn status(revision: &Revision) -> Option<&str> {
            match revision {
                Revision::Status { status, .. } | Revision::Rules { status, .. } => Some(status),
                Revision::Activity(_) => None,
            }
        }
        fn activity(revision: &Revision) -> Option<&ActivityRevision> {
            match revision {
                Revision::Status { activity, .. } => activity.as_ref(),
                Revision::Activity(activity) => Some(activity),
                Revision::Rules { .. } => None,
            }
        }
        if matches!(
            (self, current),
            (Self::Rules { .. }, Self::Rules { .. }) | (Self::Status { .. }, Self::Status { .. })
        ) {
            return self == current;
        }
        status(self)
            .zip(status(current))
            .is_none_or(|(old, new)| old == new)
            && activity(self)
                .zip(activity(current))
                .is_none_or(|(old, new)| old == new)
    }
}

/// A read scope and its current revision from a successful live authorization check.
/// Obtain a fresh check for each lookup and again at delivery. Call `invalidate`
/// when verification reveals that a device or session is no longer authorized.
pub struct LiveRead<'a> {
    key: &'a ReadKey,
    revision: &'a Revision,
    policy: &'a CachePolicy,
}

impl<'a> LiveRead<'a> {
    pub fn verified(
        key: &'a ReadKey,
        revision: &'a Revision,
        policy: &'a CachePolicy,
    ) -> Option<Self> {
        let scope = &key.scope;
        ([
            &scope.device,
            &scope.session,
            &scope.principal,
            &scope.grant_generation,
            &scope.cache_generation,
        ]
        .iter()
        .all(|value| !value.is_empty())
            && scope.cache_generation.as_ref() == policy.generation
            && revision.applies_to(key.resource))
        .then_some(Self {
            key,
            revision,
            policy,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReadMode {
    PreferCache,
    Refresh,
}

/// Opaque identity for one fetch, usable as the key in a transport's waiter table.
#[derive(Clone)]
pub struct FlightId(Arc<()>);

impl PartialEq for FlightId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for FlightId {}

impl Hash for FlightId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Arc::as_ptr(&self.0).hash(state);
    }
}

#[derive(Clone)]
pub struct Flight {
    pub id: FlightId,
    /// Use the same deadline for the fetch and all of its waiters.
    pub expires_at: Instant,
}

pub enum Begin {
    Hit(Arc<[u8]>),
    InFlight(Flight),
    Fetch(Flight),
    /// Read directly and verify the live result before delivery. A bypass carries no
    /// flight or retained bytes and its result cannot enter the cache.
    Bypass,
}

pub enum Invalidate<'a> {
    All,
    Device(&'a str),
    Session {
        device: &'a str,
        session: &'a str,
    },
    Resource {
        device: &'a str,
        resource: Resource,
    },
    /// Sweep expired bytes and pending metadata when no reads arrive.
    Expired(Instant),
}

struct Slot {
    revision: Revision,
    expires_at: Instant,
    bytes: usize,
    state: SlotState,
}

enum SlotState {
    Pending(FlightId),
    Cached { value: Arc<[u8]>, last_used: u128 },
}

struct Device {
    policy: CachePolicy,
    limit: usize,
    used: usize,
    slots: BTreeMap<ReadKey, Slot>,
}

impl Device {
    fn header_bytes(key: &ReadKey, policy: &CachePolicy) -> usize {
        (NODE_SLOTS * size_of::<(Box<str>, Device)>() + ALLOCATION_RESERVE)
            .saturating_add(key.scope.device.len())
            .saturating_add(policy.generation.len())
    }

    fn retain(&mut self, keep: impl Fn(&ReadKey, &Slot) -> bool) {
        self.slots.retain(|key, slot| {
            let keep = keep(key, slot);
            if !keep {
                self.used -= slot.bytes;
            }
            keep
        });
    }

    fn remove(&mut self, key: &ReadKey) -> Option<Slot> {
        let slot = self.slots.remove(key)?;
        self.used -= slot.bytes;
        Some(slot)
    }

    fn insert(&mut self, key: ReadKey, slot: Slot) {
        self.used += slot.bytes;
        self.slots.insert(key, slot);
    }

    fn refresh(&mut self, live: &LiveRead<'_>, now: Instant) {
        self.retain(|key, slot| {
            now < slot.expires_at
                && (key.scope.session != live.key.scope.session || key.scope == live.key.scope)
                && if key == live.key {
                    &slot.revision == live.revision
                } else {
                    slot.revision.compatible_with(live.revision)
                }
        });
    }

    fn make_room(&mut self, bytes: usize) -> bool {
        let Some(available) = self.limit.checked_sub(bytes) else {
            return false;
        };
        if self.used <= available {
            return true;
        }
        let mut oldest: Vec<_> = self
            .slots
            .values()
            .filter_map(|slot| match slot.state {
                SlotState::Cached { last_used, .. } => Some((last_used, slot.bytes)),
                SlotState::Pending(_) => None,
            })
            .collect();
        oldest.sort_unstable_by_key(|&(order, _)| order);
        let mut required = self.used - available;
        let Some((cutoff, _)) = oldest.into_iter().find(|&(_, weight)| {
            required = required.saturating_sub(weight);
            required == 0
        }) else {
            return false;
        };
        self.retain(|_, slot| {
            !matches!(slot.state, SlotState::Cached { last_used, .. } if last_used <= cutoff)
        });
        true
    }

    fn begin(
        &mut self,
        live: LiveRead<'_>,
        mode: ReadMode,
        expires_at: Instant,
        order: u128,
    ) -> Begin {
        if let Some(slot) = self.slots.get_mut(live.key) {
            match &mut slot.state {
                SlotState::Pending(id) => {
                    return Begin::InFlight(Flight {
                        id: id.clone(),
                        expires_at: slot.expires_at,
                    });
                }
                SlotState::Cached { value, last_used } if mode == ReadMode::PreferCache => {
                    *last_used = order;
                    return Begin::Hit(Arc::clone(value));
                }
                SlotState::Cached { .. } => (),
            }
        }
        self.remove(live.key);
        let bytes = slot_bytes(live.key, live.revision, 0);
        if !self.make_room(bytes) {
            return Begin::Bypass;
        }
        let id = FlightId(Arc::new(()));
        self.insert(
            live.key.clone(),
            Slot {
                revision: live.revision.clone(),
                expires_at,
                bytes,
                state: SlotState::Pending(id.clone()),
            },
        );
        Begin::Fetch(Flight { id, expires_at })
    }

    fn pending(&self, key: &ReadKey, id: &FlightId) -> bool {
        self.slots
            .get(key)
            .is_some_and(|slot| matches!(&slot.state, SlotState::Pending(pending) if pending == id))
    }
}

fn slot_bytes(key: &ReadKey, revision: &Revision, value: usize) -> usize {
    [
        key.scope.device.len(),
        key.scope.session.len(),
        key.scope.principal.len(),
        key.scope.grant_generation.len(),
        key.scope.cache_generation.len(),
        key.filter.as_ref().map_or(0, |filter| filter.len()),
        key.page.as_ref().map_or(0, |page| page.len()),
        revision.bytes(),
        value,
    ]
    .into_iter()
    .fold(
        NODE_SLOTS * size_of::<(ReadKey, Slot)>() + ALLOCATION_RESERVE,
        usize::saturating_add,
    )
}

/// The cache and all of its pending requests live only in memory. Transport callers
/// serialize calls and use monotonic `Instant` values from one time source.
pub struct ReadCache {
    consumer_bytes_per_device: usize,
    devices: BTreeMap<Box<str>, Device>,
    order: u128,
}

impl ReadCache {
    pub fn new(consumer_bytes_per_device: usize) -> Self {
        Self {
            consumer_bytes_per_device,
            devices: BTreeMap::new(),
            order: 0,
        }
    }

    pub fn begin(&mut self, live: LiveRead<'_>, mode: ReadMode, now: Instant) -> Begin {
        let name = live.key.scope.device.as_ref();
        if self
            .devices
            .get(name)
            .is_some_and(|device| &device.policy != live.policy)
        {
            self.devices.remove(name);
        }
        if let Some(device) = self.devices.get_mut(name) {
            device.refresh(&live, now);
        }
        let ttl = live.key.resource.ttl(live.policy);
        let limit = self.consumer_bytes_per_device.min(
            usize::try_from(live.policy.max_memory_mb)
                .unwrap_or(usize::MAX)
                .saturating_mul(MEBIBYTE),
        );
        let result = if live.policy.enabled && !ttl.is_zero() {
            if let Some(expires_at) = now.checked_add(ttl) {
                self.begin_before(live, mode, expires_at, limit)
            } else {
                Begin::Bypass
            }
        } else {
            Begin::Bypass
        };
        self.drop_empty(name);
        result
    }

    fn begin_before(
        &mut self,
        live: LiveRead<'_>,
        mode: ReadMode,
        expires_at: Instant,
        limit: usize,
    ) -> Begin {
        let name = live.key.scope.device.as_ref();
        let header = Device::header_bytes(live.key, live.policy);
        if header.saturating_add(slot_bytes(live.key, live.revision, 0)) > limit {
            return Begin::Bypass;
        }
        if !self.devices.contains_key(name) {
            self.devices.insert(
                name.into(),
                Device {
                    policy: live.policy.clone(),
                    limit,
                    used: header,
                    slots: BTreeMap::new(),
                },
            );
        }
        self.order = self.order.saturating_add(1);
        self.devices.get_mut(name).map_or(Begin::Bypass, |device| {
            device.begin(live, mode, expires_at, self.order)
        })
    }

    /// Finish an outstanding fetch with freshly verified authorization for the
    /// result's scope and revision. Deliver successful bytes only to this flight's
    /// waiters. An expired, replaced, or invalidated flight returns no bytes.
    pub fn finish(
        &mut self,
        key: &ReadKey,
        id: &FlightId,
        live: LiveRead<'_>,
        bytes: Vec<u8>,
        now: Instant,
    ) -> Option<Arc<[u8]>> {
        let name = key.scope.device.as_ref();
        let device = self.devices.get_mut(name)?;
        if !device.pending(key, id) {
            return None;
        }
        if live.key.scope.device == key.scope.device {
            if &device.policy != live.policy {
                self.devices.remove(name);
                return None;
            }
            device.refresh(&live, now);
            if !device.pending(key, id) {
                self.drop_empty(name);
                return None;
            }
        }
        let pending = device.remove(key)?;
        let result = if now < pending.expires_at
            && live.key == key
            && &device.policy == live.policy
            && &pending.revision == live.revision
        {
            let charged = slot_bytes(key, live.revision, bytes.len());
            let value: Arc<[u8]> = bytes.into();
            if device.make_room(charged) {
                self.order = self.order.saturating_add(1);
                device.insert(
                    key.clone(),
                    Slot {
                        revision: pending.revision,
                        expires_at: pending.expires_at,
                        bytes: charged,
                        state: SlotState::Cached {
                            value: Arc::clone(&value),
                            last_used: self.order,
                        },
                    },
                );
            }
            Some(value)
        } else {
            None
        };
        self.drop_empty(name);
        result
    }

    /// Release pending metadata on a failed or abandoned fetch. Notify the
    /// transport's waiters for the canceled ID immediately.
    pub fn cancel(&mut self, key: &ReadKey, id: &FlightId) -> bool {
        let name = key.scope.device.as_ref();
        let removed = self
            .devices
            .get_mut(name)
            .is_some_and(|device| device.pending(key, id) && device.remove(key).is_some());
        self.drop_empty(name);
        removed
    }

    /// The invalidation entry point for mutations and connection or authorization
    /// changes. Retire affected transport waiters as well. Removing their pending
    /// IDs prevents even a later successful response from refilling the cache.
    pub fn invalidate(&mut self, affected: Invalidate<'_>) {
        match affected {
            Invalidate::All => self.devices.clear(),
            Invalidate::Device(name) => {
                self.devices.remove(name);
            }
            Invalidate::Session { device, session } => {
                if let Some(cache) = self.devices.get_mut(device) {
                    cache.retain(|key, _| key.scope.session.as_ref() != session);
                }
                self.drop_empty(device);
            }
            Invalidate::Resource { device, resource } => {
                if let Some(cache) = self.devices.get_mut(device) {
                    cache.retain(|key, _| key.resource != resource);
                }
                self.drop_empty(device);
            }
            Invalidate::Expired(now) => {
                self.devices.retain(|_, device| {
                    device.retain(|_, slot| now < slot.expires_at);
                    !device.slots.is_empty()
                });
            }
        }
    }

    fn drop_empty(&mut self, name: &str) {
        if self
            .devices
            .get(name)
            .is_some_and(|device| device.slots.is_empty())
        {
            self.devices.remove(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> CachePolicy {
        CachePolicy {
            generation: "boot-1".into(),
            ..CachePolicy::default()
        }
    }

    fn key(resource: Resource) -> ReadKey {
        ReadKey {
            scope: Scope {
                device: "router".into(),
                session: "session-1".into(),
                principal: "admin-1".into(),
                grant_generation: "grants-1".into(),
                cache_generation: "boot-1".into(),
            },
            resource,
            projection: Projection::Redacted,
            filter: None,
            page: None,
        }
    }

    fn live<'a>(key: &'a ReadKey, revision: &'a Revision, policy: &'a CachePolicy) -> LiveRead<'a> {
        LiveRead::verified(key, revision, policy).expect("fresh authorization")
    }

    fn fetch(result: Begin) -> Flight {
        let Begin::Fetch(flight) = result else {
            panic!("expected a fresh fetch");
        };
        flight
    }

    fn fill(
        cache: &mut ReadCache,
        key: &ReadKey,
        revision: &Revision,
        policy: &CachePolicy,
        payload: &[u8],
        now: Instant,
    ) {
        let flight = fetch(cache.begin(live(key, revision, policy), ReadMode::PreferCache, now));
        let delivered = cache
            .finish(
                key,
                &flight.id,
                live(key, revision, policy),
                payload.to_vec(),
                now,
            )
            .expect("authorized read delivery");
        assert_eq!(&*delivered, payload);
    }

    fn status_revision(status: &str) -> Revision {
        Revision::Status {
            status: status.into(),
            activity: None,
            inventory: None,
        }
    }

    fn rules_revision(rules: &str, status: &str) -> Revision {
        Revision::Rules {
            rules: rules.into(),
            status: status.into(),
            inventory: None,
        }
    }

    #[test]
    fn uses_the_original_expiry_even_after_a_hit() {
        let mut cache = ReadCache::new(MEBIBYTE);
        let policy = policy();
        let key = key(Resource::Status);
        let revision = status_revision("status-1");
        let start = Instant::now();
        let flight =
            fetch(cache.begin(live(&key, &revision, &policy), ReadMode::PreferCache, start));
        let last = start + Duration::from_secs(3599);
        let deadline = start + Duration::from_secs(3600);
        assert_eq!(flight.expires_at, deadline);
        assert!(
            cache
                .finish(
                    &key,
                    &flight.id,
                    live(&key, &revision, &policy),
                    b"ok".to_vec(),
                    last
                )
                .is_some()
        );
        assert!(
            matches!(cache.begin(live(&key, &revision, &policy), ReadMode::PreferCache, last), Begin::Hit(value) if &*value == b"ok")
        );
        assert!(matches!(
            cache.begin(
                live(&key, &revision, &policy),
                ReadMode::PreferCache,
                deadline
            ),
            Begin::Fetch(_)
        ));
    }

    #[test]
    fn applies_category_overrides_global_disable_and_policy_generation() {
        let mut cache = ReadCache::new(MEBIBYTE);
        let mut policy = CachePolicy {
            status_ttl_seconds: 2,
            activity_ttl_seconds: 0,
            ..policy()
        };
        let mut status = key(Resource::Status);
        let rules = key(Resource::Rules);
        let activity = key(Resource::Activity);
        let status_rev = status_revision("status-1");
        let rules_rev = rules_revision("rules-1", "status-1");
        let activity_rev = Revision::Activity(ActivityRevision {
            generation: "activity-1".into(),
            sequence: "1".into(),
        });
        let start = Instant::now();
        fill(&mut cache, &status, &status_rev, &policy, b"status", start);
        fill(&mut cache, &rules, &rules_rev, &policy, b"rules", start);
        assert!(matches!(
            cache.begin(
                live(&activity, &activity_rev, &policy),
                ReadMode::PreferCache,
                start
            ),
            Begin::Bypass
        ));
        let end = start + Duration::from_secs(2);
        let pending = fetch(cache.begin(
            live(&status, &status_rev, &policy),
            ReadMode::PreferCache,
            end,
        ));
        assert!(matches!(
            cache.begin(
                live(&rules, &rules_rev, &policy),
                ReadMode::PreferCache,
                end
            ),
            Begin::Hit(_)
        ));
        policy.enabled = false;
        assert!(matches!(
            cache.begin(
                live(&rules, &rules_rev, &policy),
                ReadMode::PreferCache,
                end
            ),
            Begin::Bypass
        ));
        assert!(
            cache
                .finish(
                    &status,
                    &pending.id,
                    live(&status, &status_rev, &policy),
                    vec![1],
                    end
                )
                .is_none()
        );
        assert!(cache.devices.is_empty());
        policy.enabled = true;
        policy.generation = "boot-2".into();
        assert!(LiveRead::verified(&status, &status_rev, &policy).is_none());
        status.scope.cache_generation = "boot-2".into();
        assert!(matches!(
            cache.begin(
                live(&status, &status_rev, &policy),
                ReadMode::PreferCache,
                end
            ),
            Begin::Fetch(_)
        ));
        assert!(LiveRead::verified(&status, &rules_rev, &policy).is_none());
    }

    #[test]
    fn isolates_principals_projection_filters_and_pages() {
        let mut cache = ReadCache::new(MEBIBYTE);
        let policy = policy();
        let key = key(Resource::Activity);
        let revision = Revision::Activity(ActivityRevision {
            generation: "one".into(),
            sequence: "22".into(),
        });
        let now = Instant::now();
        fill(&mut cache, &key, &revision, &policy, b"reader-1", now);
        let mut reader2 = key.clone();
        reader2.scope.principal = "admin-2".into();
        reader2.scope.session = "session-2".into();
        fill(&mut cache, &reader2, &revision, &policy, b"reader-2", now);
        let projected = ReadKey {
            projection: Projection::Destinations,
            ..key.clone()
        };
        let filtered = ReadKey {
            filter: Some("example.test".into()),
            ..key.clone()
        };
        let older = ReadKey {
            page: Some("older:2".into()),
            ..key.clone()
        };
        for read in [&projected, &filtered, &older] {
            assert!(matches!(
                cache.begin(live(read, &revision, &policy), ReadMode::PreferCache, now),
                Begin::Fetch(_)
            ));
        }
        assert!(
            matches!(cache.begin(live(&key, &revision, &policy), ReadMode::PreferCache, now), Begin::Hit(value) if &*value == b"reader-1")
        );
        assert!(
            matches!(cache.begin(live(&reader2, &revision, &policy), ReadMode::PreferCache, now), Begin::Hit(value) if &*value == b"reader-2")
        );
    }

    #[test]
    fn a_new_live_revision_invalidates_previous_reads_across_sessions() {
        let policy = policy();
        let now = Instant::now();
        let mut cache = ReadCache::new(MEBIBYTE);
        let status = key(Resource::Status);
        let rules = key(Resource::Rules);
        let previous = status_revision("status-1");
        let changed = status_revision("status-2");
        let rules_rev = rules_revision("rules-1", "status-1");
        let mut other = status.clone();
        other.scope.principal = "admin-2".into();
        other.scope.session = "session-2".into();
        let pending =
            fetch(cache.begin(live(&other, &previous, &policy), ReadMode::PreferCache, now));
        fill(&mut cache, &status, &previous, &policy, b"older", now);
        fill(&mut cache, &rules, &rules_rev, &policy, b"rules", now);
        assert!(matches!(
            cache.begin(live(&status, &changed, &policy), ReadMode::PreferCache, now),
            Begin::Fetch(_)
        ));
        assert!(!cache.cancel(&other, &pending.id));
        assert!(matches!(
            cache.begin(
                live(&rules, &rules_revision("rules-1", "status-2"), &policy),
                ReadMode::PreferCache,
                now
            ),
            Begin::Fetch(_)
        ));
    }

    #[test]
    fn inventory_and_activity_revisions_fence_unchanged_policy_and_host_status() {
        let policy = policy();
        let now = Instant::now();
        let mut cache = ReadCache::new(MEBIBYTE);
        let rules = key(Resource::Rules);
        let on = Revision::Rules {
            rules: "rules-3".into(),
            status: "enforcing".into(),
            inventory: Some("inventory-a".into()),
        };
        fill(&mut cache, &rules, &on, &policy, b"online", now);
        let offline = rules_revision("rules-3", "enforcing");
        assert!(matches!(
            cache.begin(live(&rules, &offline, &policy), ReadMode::PreferCache, now),
            Begin::Fetch(_)
        ));

        let status = key(Resource::Status);
        let activity_version = |sequence: &str| ActivityRevision {
            generation: "activity-a".into(),
            sequence: sequence.into(),
        };
        let observed = Revision::Status {
            status: "enforcing".into(),
            activity: Some(activity_version("5")),
            inventory: None,
        };
        let status_read = fetch(cache.begin(
            live(&status, &observed, &policy),
            ReadMode::PreferCache,
            now,
        ));
        let activity = key(Resource::Activity);
        let advanced = Revision::Activity(activity_version("6"));
        assert!(matches!(
            cache.begin(
                live(&activity, &advanced, &policy),
                ReadMode::PreferCache,
                now
            ),
            Begin::Fetch(_)
        ));
        assert!(!cache.cancel(&status, &status_read.id));
    }

    #[test]
    fn manual_refresh_and_concurrent_reads_share_only_the_current_flight() {
        let mut cache = ReadCache::new(MEBIBYTE);
        let policy = policy();
        let key = key(Resource::Rules);
        let revision = rules_revision("rules-1", "status-1");
        let now = Instant::now();
        fill(&mut cache, &key, &revision, &policy, b"old", now);
        let refreshed = fetch(cache.begin(live(&key, &revision, &policy), ReadMode::Refresh, now));
        for mode in [ReadMode::PreferCache, ReadMode::Refresh] {
            assert!(
                matches!(cache.begin(live(&key, &revision, &policy), mode, now), Begin::InFlight(flight) if flight.id == refreshed.id)
            );
        }
        assert!(cache.cancel(&key, &refreshed.id));
        let retry = fetch(cache.begin(live(&key, &revision, &policy), ReadMode::PreferCache, now));
        assert!(retry.id != refreshed.id);
        assert!(!cache.cancel(&key, &refreshed.id));
        assert!(
            cache
                .finish(
                    &key,
                    &retry.id,
                    live(&key, &revision, &policy),
                    b"new".to_vec(),
                    now
                )
                .is_some()
        );
        assert!(
            matches!(cache.begin(live(&key, &revision, &policy), ReadMode::PreferCache, now), Begin::Hit(value) if &*value == b"new")
        );
    }

    #[test]
    fn invalidation_and_revalidation_fence_late_responses() {
        let mut cache = ReadCache::new(MEBIBYTE);
        let policy = policy();
        let key = key(Resource::Status);
        let first = status_revision("status-1");
        let second = status_revision("status-2");
        let now = Instant::now();
        let old = fetch(cache.begin(live(&key, &first, &policy), ReadMode::PreferCache, now));
        cache.invalidate(Invalidate::Session {
            device: "router",
            session: "session-1",
        });
        let current = fetch(cache.begin(live(&key, &first, &policy), ReadMode::PreferCache, now));
        assert!(
            cache
                .finish(&key, &old.id, live(&key, &first, &policy), vec![1], now)
                .is_none()
        );
        assert!(
            cache
                .finish(
                    &key,
                    &current.id,
                    live(&key, &second, &policy),
                    vec![2],
                    now
                )
                .is_none()
        );
        let live_revision =
            fetch(cache.begin(live(&key, &second, &policy), ReadMode::PreferCache, now));
        let mut revoked = key.clone();
        revoked.scope.grant_generation = "grants-2".into();
        assert!(
            cache
                .finish(
                    &key,
                    &live_revision.id,
                    live(&revoked, &second, &policy),
                    vec![3],
                    now
                )
                .is_none()
        );
        let granted =
            fetch(cache.begin(live(&revoked, &second, &policy), ReadMode::PreferCache, now));
        cache.invalidate(Invalidate::Resource {
            device: "router",
            resource: Resource::Status,
        });
        assert!(
            cache
                .finish(
                    &revoked,
                    &granted.id,
                    live(&revoked, &second, &policy),
                    vec![4],
                    now
                )
                .is_none()
        );
        assert!(cache.devices.is_empty());
    }

    #[test]
    fn evicts_lru_across_categories_and_keeps_device_budgets_independent() {
        let policy = policy();
        let status = key(Resource::Status);
        let rules = key(Resource::Rules);
        let activity = key(Resource::Activity);
        let status_rev = status_revision("r");
        let rules_rev = rules_revision("r", "r");
        let activity_rev = Revision::Activity(ActivityRevision {
            generation: "r".into(),
            sequence: "1".into(),
        });
        let now = Instant::now();
        let limit = Device::header_bytes(&status, &policy)
            + slot_bytes(&status, &status_rev, 10)
            + slot_bytes(&activity, &activity_rev, 10);
        let mut cache = ReadCache::new(limit);
        fill(
            &mut cache,
            &status,
            &status_rev,
            &policy,
            b"0123456789",
            now,
        );
        fill(&mut cache, &rules, &rules_rev, &policy, b"0123456789", now);
        assert!(matches!(
            cache.begin(
                live(&status, &status_rev, &policy),
                ReadMode::PreferCache,
                now
            ),
            Begin::Hit(_)
        ));
        fill(
            &mut cache,
            &activity,
            &activity_rev,
            &policy,
            b"0123456789",
            now,
        );
        let mut other = status.clone();
        other.scope.device = "remote".into();
        fill(&mut cache, &other, &status_rev, &policy, b"0123456789", now);
        let device = cache.devices.get("router").unwrap();
        assert!(device.slots.contains_key(&status));
        assert!(device.slots.contains_key(&activity));
        assert!(!device.slots.contains_key(&rules));
        assert!(device.used <= limit);
        assert!(matches!(
            cache.begin(
                live(&other, &status_rev, &policy),
                ReadMode::PreferCache,
                now
            ),
            Begin::Hit(_)
        ));
    }

    #[test]
    fn obeys_the_host_cap_and_bounds_pending_metadata_until_expiry() {
        let policy = CachePolicy {
            max_memory_mb: 1,
            status_ttl_seconds: 2,
            ..policy()
        };
        let key = key(Resource::Status);
        let revision = status_revision("r");
        let start = Instant::now();
        let mut larger_consumer = ReadCache::new(4 * MEBIBYTE);
        let too_large = fetch(larger_consumer.begin(
            live(&key, &revision, &policy),
            ReadMode::PreferCache,
            start,
        ));
        assert!(
            larger_consumer
                .finish(
                    &key,
                    &too_large.id,
                    live(&key, &revision, &policy),
                    vec![0; MEBIBYTE],
                    start
                )
                .is_some()
        );
        assert!(larger_consumer.devices.is_empty());

        let second = ReadKey {
            projection: Projection::Destinations,
            ..key.clone()
        };
        let budget = Device::header_bytes(&key, &policy) + slot_bytes(&key, &revision, 0);
        let mut cache = ReadCache::new(budget);
        let first =
            fetch(cache.begin(live(&key, &revision, &policy), ReadMode::PreferCache, start));
        assert!(matches!(
            cache.begin(
                live(&second, &revision, &policy),
                ReadMode::PreferCache,
                start
            ),
            Begin::Bypass
        ));
        let expired = start + Duration::from_secs(2);
        cache.invalidate(Invalidate::Expired(expired));
        assert!(cache.devices.is_empty());
        assert!(
            cache
                .finish(
                    &key,
                    &first.id,
                    live(&key, &revision, &policy),
                    vec![0],
                    expired
                )
                .is_none()
        );
        assert!(matches!(
            cache.begin(
                live(&second, &revision, &policy),
                ReadMode::PreferCache,
                expired
            ),
            Begin::Fetch(_)
        ));
    }
}
