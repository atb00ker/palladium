//! DNS grants are held in memory and installed in WFP's dynamic session. The resolver
//! runs off the control thread, so a stalled system lookup cannot hold the named pipe.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use palladium_firewall::rules::{Mode, Policy, covers, domain};
use palladium_firewall_windows::{DnsAnswer, MAX_DNS_NAMES, WindowsFirewall};

const LOOKUP_INTERVAL: Duration = Duration::from_secs(300);
const OBSERVATION_LIFETIME: Duration = Duration::from_secs(3600);
const MAX_ADDRESSES: usize = 64;

pub struct Cache {
    queries: SyncSender<Vec<String>>,
    active: Policy,
    cache: BTreeMap<String, BTreeMap<IpAddr, Instant>>,
    lookup_at: Instant,
    refresh_at: Instant,
    dirty: bool,
}

impl Cache {
    pub fn invalidate(&mut self) {
        self.dirty = true;
    }

    pub fn start(answers: SyncSender<DnsAnswer>) -> io::Result<Self> {
        let (queries, requested) = mpsc::sync_channel::<Vec<String>>(1);
        std::thread::Builder::new()
            .name("firewall-dns".into())
            .spawn(move || {
                while let Ok(names) = requested.recv() {
                    for name in names {
                        let Ok(addresses) = (name.as_str(), 0).to_socket_addrs() else {
                            continue;
                        };
                        let addresses = addresses
                            .map(|address| address.ip())
                            .take(MAX_ADDRESSES)
                            .collect();
                        if let Err(TrySendError::Disconnected(_)) =
                            answers.try_send(DnsAnswer { name, addresses })
                        {
                            return;
                        }
                    }
                }
            })?;
        let now = Instant::now();
        Ok(Self {
            queries,
            active: Policy::default(),
            cache: BTreeMap::new(),
            lookup_at: now,
            refresh_at: now,
            dirty: false,
        })
    }

    pub fn update(
        &mut self,
        policy: &Policy,
        answers: &Receiver<DnsAnswer>,
        engine: &mut WindowsFirewall,
    ) {
        let now = Instant::now();
        if self.active != *policy {
            self.active = policy.clone();
            self.dirty = true;
            self.lookup_at = now;
            self.refresh_at = now;
            self.cache.retain(|name, _| interested(policy, name));
        }

        if now >= self.lookup_at {
            let queries = queries(policy);
            if queries.is_empty() || self.queries.try_send(queries).is_ok() {
                self.lookup_at = now + LOOKUP_INTERVAL;
            }
        }

        self.cache.retain(|_, addresses| {
            self.dirty |= expire(addresses, now);
            !addresses.is_empty()
        });
        for answer in answers.try_iter().take(128) {
            let Some(name) = domain(&answer.name) else {
                continue;
            };
            if !interested(policy, &name)
                || (self.cache.len() >= MAX_DNS_NAMES * 2 && !self.cache.contains_key(&name))
            {
                continue;
            }
            let addresses = self.cache.entry(name).or_default();
            self.dirty |= observe(addresses, answer.addresses, now + OBSERVATION_LIFETIME);
        }

        if self.dirty && now >= self.refresh_at {
            let snapshot: Vec<_> = self
                .cache
                .iter()
                .map(|(name, addresses)| DnsAnswer {
                    name: name.clone(),
                    addresses: addresses.keys().copied().collect(),
                })
                .collect();
            match engine.refresh_dns(&snapshot) {
                Ok(()) => self.dirty = false,
                Err(error) => tracing::warn!(%error, "firewall.dns.refresh_failed"),
            }
            self.refresh_at = now + Duration::from_secs(1);
        }
    }
}

fn queries(policy: &Policy) -> Vec<String> {
    let names = policy
        .apps
        .iter()
        .filter(|rule| rule.mode == Mode::Limit)
        .flat_map(|rule| &rule.domains)
        .collect::<BTreeSet<_>>();
    // Prioritize names explicitly selected by the user over the www. fallback.
    names
        .iter()
        .map(|name| (*name).clone())
        .chain(
            names
                .iter()
                .filter(|name| !name.starts_with("www.") && name.len() <= 249)
                .map(|name| format!("www.{name}"))
                .filter(|name| !names.contains(name)),
        )
        .take(MAX_DNS_NAMES * 2)
        .collect()
}

fn expire(addresses: &mut BTreeMap<IpAddr, Instant>, now: Instant) -> bool {
    let before = addresses.len();
    addresses.retain(|_, expiry| *expiry > now);
    addresses.len() != before
}

fn observe(
    addresses: &mut BTreeMap<IpAddr, Instant>,
    incoming: Vec<IpAddr>,
    expires: Instant,
) -> bool {
    let before = addresses.len();
    for address in incoming.into_iter().take(MAX_ADDRESSES) {
        let address = address.to_canonical();
        if addresses.len() < MAX_ADDRESSES || addresses.contains_key(&address) {
            addresses.insert(address, expires);
        }
    }
    addresses.len() != before
}

fn interested(policy: &Policy, name: &str) -> bool {
    policy.apps.iter().any(|rule| {
        rule.mode == Mode::Limit && rule.domains.iter().any(|pattern| covers(pattern, name))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_separate_dns_answers_until_each_expires() {
        let mut addresses = BTreeMap::new();
        let now = Instant::now();
        let ipv4 = "192.0.2.1".parse().expect("IPv4 address");
        let ipv6 = "2001:db8::1".parse().expect("IPv6 address");
        assert!(observe(
            &mut addresses,
            vec![ipv4],
            now + Duration::from_secs(10)
        ));
        assert!(observe(
            &mut addresses,
            vec![ipv6],
            now + Duration::from_secs(20)
        ));
        assert_eq!(addresses.len(), 2);
        assert!(expire(&mut addresses, now + Duration::from_secs(10)));
        assert_eq!(addresses.keys().copied().collect::<Vec<_>>(), vec![ipv6]);
    }
}
