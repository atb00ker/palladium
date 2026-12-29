use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;

use palladium_firewall::rules::{Mode, Network, Policy, Reason};

use crate::dns::DnsAnswer;

const EXCEPTIONS: [&str; 11] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Filter {
    pub name: &'static str,
    pub ipv4: bool,
    pub direction: Direction,
    pub action: Action,
    /// A WFP weight range. Package rules take precedence over executable rules.
    pub weight: u8,
    pub conditions: Vec<Condition>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Direction {
    Outbound,
    Inbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Action {
    Permit,
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Identity {
    Program(Vec<u8>),
    Package(Vec<u32>),
}

impl Identity {
    fn priority(&self) -> u8 {
        match self {
            Self::Program(_) => 1,
            Self::Package(_) => 5,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Condition {
    App(Identity),
    Remote(Network),
    RemotePort(u16),
    Protocol(u8),
    IcmpType(u16),
    Loopback,
    ServiceAccount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Attribution {
    pub app: usize,
    pub reason: Option<Reason>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Planned {
    pub filter: Filter,
    pub attribution: Option<Attribution>,
}

const DIRECTIONS: [Direction; 2] = [Direction::Outbound, Direction::Inbound];

const MAX_APPLICATIONS: usize = 512;
const MAX_DOMAIN_RULES: usize = 2048;
pub const MAX_DNS_NAMES: usize = 512;
const MAX_FILTERS: usize = 4096;
const EXCEPTION_RESERVE: usize = 64;
const MAX_DNS_FILTERS: usize = 2048;

pub(crate) fn validate_size(policy: &Policy) -> io::Result<()> {
    let mut count = EXCEPTION_RESERVE;
    let mut domains = 0;
    let mut names = HashSet::new();
    for app in &policy.apps {
        count += 4 + 2 * app.networks.len();
        domains += app.domains.len();
        names.extend(&app.domains);
    }
    if policy.apps.len() > MAX_APPLICATIONS
        || domains > MAX_DOMAIN_RULES
        || names.len() > MAX_DNS_NAMES
        || count > MAX_FILTERS
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows firewall policy exceeds the limit of 512 apps, 512 unique DNS names, 2048 domain rules, or 4096 filters",
        ));
    }
    Ok(())
}

pub(crate) fn persistent(policy: &Policy, identities: &[Identity]) -> Vec<Planned> {
    if policy.apps.iter().all(|app| app.mode == Mode::Allow) {
        return Vec::new();
    }

    let mut planned = Vec::new();
    for (index, (app, identity)) in policy.apps.iter().zip(identities).enumerate() {
        let reason = match app.mode {
            Mode::Block => Some(Reason::App),
            Mode::Limit => Some(Reason::Sites),
            Mode::Allow => None,
            Mode::Except => unreachable!("unsupported policy"),
        };
        for ipv4 in [true, false] {
            for direction in DIRECTIONS {
                if let Some(reason) = reason {
                    planned.push(Planned {
                        filter: Filter {
                            name: "Palladium Firewall: Block app",
                            ipv4,
                            direction,
                            action: Action::Block,
                            weight: identity.priority(),
                            conditions: vec![Condition::App(identity.clone())],
                        },
                        attribution: Some(Attribution {
                            app: index,
                            reason: Some(reason),
                        }),
                    });
                } else if matches!(identity, Identity::Package(_)) {
                    // The explicit Store-app rule takes precedence over a path rule.
                    planned.push(site(
                        index,
                        identity,
                        None,
                        ipv4,
                        direction,
                        "Palladium Firewall: Allow app",
                    ));
                }
                for network in app
                    .networks
                    .iter()
                    .filter(|network| network.is_ipv4() == ipv4)
                {
                    planned.push(site(
                        index,
                        identity,
                        Some(*network),
                        ipv4,
                        direction,
                        "Palladium Firewall: Allow site",
                    ));
                }
            }
        }
    }
    exceptions(&mut planned);
    planned
}

fn site(
    index: usize,
    identity: &Identity,
    network: Option<Network>,
    ipv4: bool,
    direction: Direction,
    name: &'static str,
) -> Planned {
    let mut conditions = vec![Condition::App(identity.clone())];
    if let Some(network) = network.filter(|network| network.prefix != 0) {
        conditions.push(Condition::Remote(network));
    }
    Planned {
        filter: Filter {
            name,
            ipv4,
            direction,
            action: Action::Permit,
            weight: identity.priority() + 2,
            conditions,
        },
        attribution: Some(Attribution {
            app: index,
            reason: None,
        }),
    }
}

fn exceptions(planned: &mut Vec<Planned>) {
    let networks: Vec<_> = EXCEPTIONS
        .iter()
        .filter_map(|text| Network::parse(text))
        .collect();

    for ipv4 in [true, false] {
        for direction in DIRECTIONS {
            let mut allow = |conditions| planned.push(exception(ipv4, direction, conditions));
            allow(vec![Condition::Loopback]);
            allow(vec![Condition::ServiceAccount]);
            for network in networks.iter().filter(|network| network.is_ipv4() == ipv4) {
                allow(vec![Condition::Remote(*network)]);
            }
            if direction == Direction::Outbound {
                for protocol in [6, 17] {
                    allow(vec![
                        Condition::Protocol(protocol),
                        Condition::RemotePort(53),
                    ]);
                }
            }
            let dhcp = if ipv4 { [67, 68] } else { [546, 547] };
            for port in dhcp {
                allow(vec![Condition::Protocol(17), Condition::RemotePort(port)]);
            }
            if !ipv4 {
                for kind in 133..=137 {
                    allow(vec![Condition::Protocol(58), Condition::IcmpType(kind)]);
                }
            }
        }
    }
}

fn exception(ipv4: bool, direction: Direction, conditions: Vec<Condition>) -> Planned {
    Planned {
        filter: Filter {
            name: "Palladium Firewall: Network exception",
            ipv4,
            direction,
            action: Action::Permit,
            weight: 10,
            conditions,
        },
        attribution: None,
    }
}

pub(crate) fn routes(networks: &[Network]) -> HashSet<Planned> {
    networks
        .iter()
        .flat_map(|network| {
            DIRECTIONS.map(|direction| {
                exception(
                    network.is_ipv4(),
                    direction,
                    vec![Condition::Remote(*network)],
                )
            })
        })
        .collect()
}

pub(crate) fn transient(
    policy: &Policy,
    identities: &[Identity],
    answers: &[DnsAnswer],
) -> HashSet<Planned> {
    let mut by_domain = HashMap::<&str, Vec<(usize, &Identity)>>::new();
    for (index, (app, identity)) in policy.apps.iter().zip(identities).enumerate() {
        if app.mode == Mode::Limit {
            for domain in &app.domains {
                by_domain.entry(domain).or_default().push((index, identity));
            }
        }
    }
    let mut planned = HashSet::new();
    if by_domain.is_empty() {
        return planned;
    }
    let mut answers: Vec<_> = answers.iter().collect();
    answers.sort_by(|first, second| {
        first
            .name
            .cmp(&second.name)
            .then_with(|| first.addresses.cmp(&second.addresses))
    });
    for answer in answers {
        let suffixes = std::iter::once(answer.name.as_str()).chain(
            answer
                .name
                .match_indices('.')
                .map(|(index, _)| &answer.name[index + 1..]),
        );
        let addresses: BTreeSet<_> = answer
            .addresses
            .iter()
            .map(|address| address.to_canonical())
            .collect();
        for (index, identity) in suffixes
            .filter_map(|suffix| by_domain.get(suffix))
            .flatten()
            .copied()
        {
            for address in addresses.iter().copied() {
                let bits = if address.is_ipv4() { 32 } else { 128 };
                let network = Network::new(address, bits);
                for direction in DIRECTIONS {
                    planned.insert(site(
                        index,
                        identity,
                        Some(network),
                        address.is_ipv4(),
                        direction,
                        "Palladium Firewall: Allow DNS answer",
                    ));
                }
                if planned.len() >= MAX_DNS_FILTERS {
                    return planned;
                }
            }
        }
    }
    planned
}

#[cfg(test)]
mod tests {
    use super::*;

    use palladium_firewall::rules::App;

    fn limited() -> Policy {
        Policy {
            apps: vec![App {
                app: "test".into(),
                mode: Mode::Limit,
                networks: vec![Network::parse("203.0.113.0/24").expect("valid CIDR")],
                domains: vec!["example.test".into()],
                wifi: true,
                mobile: true,
                skip_exit: false,
            }],
        }
    }

    #[test]
    fn limits_both_families_and_prioritizes_own_exceptions() {
        let planned = persistent(&limited(), &[Identity::Program(vec![1])]);
        for direction in DIRECTIONS {
            for ipv4 in [true, false] {
                let layer: Vec<_> = planned
                    .iter()
                    .filter(|rule| rule.filter.direction == direction && rule.filter.ipv4 == ipv4)
                    .collect();
                let blocked = layer
                    .iter()
                    .find(|rule| rule.filter.action == Action::Block)
                    .expect("block on every layer");
                assert_eq!(
                    blocked.attribution.expect("app block").reason,
                    Some(Reason::Sites)
                );
                assert!(
                    layer
                        .iter()
                        .filter(|rule| rule.filter.action == Action::Permit)
                        .all(|rule| rule.filter.weight > blocked.filter.weight)
                );
                assert_eq!(
                    layer
                        .iter()
                        .any(|rule| rule.attribution.is_some_and(|app| app.reason.is_none())),
                    ipv4
                );
            }
        }
    }

    #[test]
    fn dns_grants_only_match_the_site_or_a_subdomain() {
        let answers = [
            DnsAnswer {
                name: "noexample.test".into(),
                addresses: vec!["203.0.113.1".parse().expect("IP")],
            },
            DnsAnswer {
                name: "www.example.test".into(),
                addresses: vec!["2001:db8::1".parse().expect("IP")],
            },
        ];
        let planned = transient(&limited(), &[Identity::Program(vec![1])], &answers);
        assert_eq!(planned.len(), 2);
        assert!(
            planned
                .iter()
                .all(|rule| !rule.filter.ipv4 && rule.filter.action == Action::Permit)
        );
    }

    #[test]
    fn dns_quota_is_deterministic() {
        let make_answer = |prefix| DnsAnswer {
            name: format!("{prefix}.example.test"),
            addresses: (0_u128..2048)
                .map(|id| std::net::IpAddr::from(std::net::Ipv6Addr::from(id + (1 << 64))))
                .collect(),
        };
        let mut answers = vec![make_answer("a"), make_answer("b")];
        let policy = limited();
        let identities = [Identity::Program(vec![1])];
        let first = transient(&policy, &identities, &answers);
        answers.reverse();
        assert_eq!(first.len(), MAX_DNS_FILTERS);
        assert_eq!(first, transient(&policy, &identities, &answers));
    }
}
