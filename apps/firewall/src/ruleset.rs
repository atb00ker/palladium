//! The nftables ruleset for a policy, as text for `nft -f`. The whole `inet palladium` table is
//! replaced in one transaction; nothing outside it is touched (ADR 001).

#[cfg(test)]
mod linux_v2_proof;

use std::collections::BTreeMap;
use std::fmt::Write;
use std::num::NonZeroU16;

use palladium_firewall::packet::Flow;
use palladium_firewall::policy::PolicyVersion;
use palladium_firewall::rules::{App, Mode, Network, Policy};

use crate::apps::{Cgroup, level, shared};
use crate::state::{Routes, TAILNET};

pub const TABLE: &str = "inet palladium";
/// Packets of user processes whose cgroup the table does not know yet. A restrictive
/// policy drops them while the helper is down.
pub const CLASSIFY_QUEUE: u16 = 43100;
/// Inbound packets on a TCP connection awaiting a visible name.
pub const SITE_INPUT_QUEUE: u16 = 43101;
pub const LOG_GROUP: u16 = 43100;
pub const ALLOWED_LOG_GROUP: u16 = 43101;
pub const MAX_INPUT_WATCHES: usize = 8192;
/// The cgroup levels the table matches on. A deeper cgroup is matched by its ancestor at the
/// deepest level.
pub const LEVELS: std::ops::RangeInclusive<usize> = 2..=10;
/// tailscaled's bypass mark: marked packets use the main routing table, not table 52 with the
/// exit node routes.
const BYPASS_MARK: &str = "0x00080000";
const MARK_MASK: &str = "0xff00ffff";

pub fn skip_mark(mark: u32) -> u32 {
    (mark & 0xff00_ffff) | 0x0008_0000
}

pub struct Inputs<'a> {
    pub policy: &'a Policy,
    pub routes: &'a Routes,
    pub cgroups: &'a [Cgroup],
    /// The first user ID of people (`UID_MIN`); lower IDs are system services.
    pub uid_min: u32,
    pub allowed_activity: bool,
    pub activity_apps: &'a BTreeMap<u64, (String, String)>,
    pub watched: &'a [Flow],
    pub approved: &'a [(usize, Flow)],
}

/// Service cgroups verified by the host administrator. Each must be a dedicated unit.
/// The service keeps control of the configured listener or client socket.
#[derive(Default)]
pub struct HostControl<'a> {
    /// External TCP management replies from these (cgroup, listener port) pairs.
    pub inbound_tcp: &'a [(&'a str, NonZeroU16)],
    /// DHCP client datagrams from these cgroups, using the client and server port pair.
    pub dhcp_clients: &'a [&'a str],
}

/// The cgroup path the table keys a cgroup on, and its level; `None` when nftables cannot
/// quote the path, or when other apps live below it: the table matches a cgroup by its
/// ancestors too, so an entry for `app.slice` would decide for every app.
pub fn key(path: &str) -> Option<(String, usize)> {
    if path.contains(['"', '\n', '\r', '\0']) || path.is_empty() || holds_units(path) {
        return None;
    }
    let depth = level(path);
    let deepest = *LEVELS.end();
    if depth < *LEVELS.start() {
        return None;
    }
    if depth <= deepest {
        return Some((path.to_string(), depth));
    }
    let ancestor: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty())
        .take(deepest)
        .collect();
    Some((ancestor.join("/"), deepest))
}

/// The key a cgroup gets under this policy. The programs in dbus-daemon's shared unit are told
/// apart only by their path, so with a rule for a path the unit stays out of the table and each
/// of its packets is decided by itself.
fn entry(policy: &Policy, path: &str) -> Option<(String, usize)> {
    if shared(path) && policy.apps.iter().any(|app| app.app.starts_with('/')) {
        return None;
    }
    key(path)
}

fn cgroup_entry(
    policy: &Policy,
    cgroup: &Cgroup,
    version: PolicyVersion,
) -> Option<(String, usize)> {
    if version == PolicyVersion::V1 {
        return entry(policy, &cgroup.path);
    }
    // An executable learned from one socket describes only that socket. Another process
    // in the same login session, service, or desktop scope can run a different executable.
    // Cache desktop verdicts only when the identity decides for the whole representable unit.
    if cgroup.app_ids.is_empty()
        || shared(&cgroup.path)
        || level(&cgroup.path) > *LEVELS.end()
        || (policy.lookup(&cgroup.app_ids, None).is_none()
            && policy.apps.iter().any(|app| app.app.starts_with('/')))
    {
        return None;
    }
    key(&cgroup.path)
}

/// Whether a cgroup is one systemd puts other units in: a slice, or a user's service manager.
fn holds_units(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.ends_with(".slice") || (name.starts_with("user@") && name.ends_with(".service"))
}

/// The verdict a cgroup gets, and whether it skips the exit node.
pub fn verdict(policy: &Policy, cgroup: &Cgroup) -> (String, bool) {
    match policy.lookup(&cgroup.app_ids, cgroup.executable.as_deref()) {
        None => ("accept".into(), false),
        Some((_, app)) if app.mode == Mode::Allow => ("accept".into(), app.skip_exit),
        Some((index, app)) => (
            format!("jump app{index}"),
            app.skip_exit && app.mode != Mode::Block,
        ),
    }
}

/// Commands that add one classified cgroup to a loaded table.
#[cfg(test)]
pub fn add_cgroup(policy: &Policy, cgroup: &Cgroup) -> Option<String> {
    add_cgroup_for_version(policy, cgroup, PolicyVersion::V1)
}

pub fn add_cgroup_for_version(
    policy: &Policy,
    cgroup: &Cgroup,
    version: PolicyVersion,
) -> Option<String> {
    let (path, level) = cgroup_entry(policy, cgroup, version)?;
    let (verdict, skip) = verdict(policy, cgroup);
    let mut text = format!("add element {TABLE} apps{level} {{ \"{path}\" : {verdict} }}\n");
    if skip && skips(policy) {
        let _ = writeln!(text, "add element {TABLE} skip{level} {{ \"{path}\" }}");
    }
    Some(text)
}

/// An unresolved owner may be one of the applications with a blocking rule.
pub fn restrictive(policy: &Policy) -> bool {
    policy.apps.iter().any(|app| app.mode != Mode::Allow)
}

/// A policy that can block an application or change its routing needs attribution.
pub fn needs_attribution(policy: &Policy) -> bool {
    restrictive(policy) || skips(policy)
}

fn skips(policy: &Policy) -> bool {
    policy
        .apps
        .iter()
        .any(|app| app.skip_exit && app.mode != Mode::Block)
}

fn set(text: &mut String, name: &str, kind: &str, flags: &str, elements: &[String]) {
    let _ = write!(text, "\tset {name} {{\n\t\ttype {kind}\n");
    if !flags.is_empty() {
        let _ = writeln!(text, "\t\tflags {flags}");
    }
    if flags.contains("interval") {
        text.push_str("\t\tauto-merge\n");
    }
    if !elements.is_empty() {
        let _ = writeln!(text, "\t\telements = {{ {} }}", elements.join(", "));
    }
    text.push_str("\t}\n");
}

fn networks(list: &[Network], ipv4: bool) -> Vec<String> {
    list.iter()
        .filter(|network| network.is_ipv4() == ipv4)
        .map(ToString::to_string)
        .collect()
}

const ALLOWED_LOG: &str = "log prefix \"palladium allowed";

fn activity_chain(text: &mut String, inputs: &Inputs<'_>) {
    let mut maps: Vec<Vec<String>> = vec![Vec::new(); *LEVELS.end() + 1];
    for (&id, (path, _)) in inputs.activity_apps {
        if let Some((path, level)) = key(path) {
            maps[level].push(format!("\"{path}\" : jump capture{id}"));
            let _ = writeln!(
                text,
                "\tchain capture{id} {{ {ALLOWED_LOG} {id}\" group {ALLOWED_LOG_GROUP} snaplen 128 queue-threshold 1 accept; }}"
            );
        }
    }
    for level in LEVELS {
        let _ = writeln!(
            text,
            "\tmap activity{level} {{\n\t\ttype cgroupsv2 : verdict"
        );
        if !maps[level].is_empty() {
            let _ = writeln!(text, "\t\telements = {{ {} }}", maps[level].join(", "));
        }
        text.push_str("\t}\n");
    }
    let _ = writeln!(
        text,
        "\tchain activity {{\n\t\ttype filter hook output priority filter + 1; policy accept;\n\t\tmeta skuid >= {} ct state new ct direction original ct original packets 1 jump capture\n\t}}\n\tchain capture {{",
        inputs.uid_min
    );
    for level in LEVELS.rev() {
        let _ = writeln!(
            text,
            "\t\tsocket cgroupv2 level {level} vmap @activity{level}"
        );
    }
    let _ = writeln!(
        text,
        "\t\t{ALLOWED_LOG}\" group {ALLOWED_LOG_GROUP} snaplen 128 queue-threshold 1\n\t}}"
    );
}

pub fn add_activity_app(path: &str, id: u64) -> Option<String> {
    let (path, level) = key(path)?;
    Some(format!(
        "add chain {TABLE} capture{id}\nadd rule {TABLE} capture{id} {ALLOWED_LOG} {id}\" group {ALLOWED_LOG_GROUP} snaplen 128 queue-threshold 1 accept\nadd element {TABLE} activity{level} {{ \"{path}\" : jump capture{id} }}\n"
    ))
}

/// The whole table. It first creates the table, so the delete always finds one, then replaces
/// it; `nft -f` runs the file as one transaction.
#[cfg(test)]
pub fn generate(inputs: &Inputs<'_>) -> String {
    generate_for_version(inputs, PolicyVersion::V1, &HostControl::default())
}

/// Version 2 requires version-aware NFQUEUE classification and explicit service adoption.
pub fn generate_for_version(
    inputs: &Inputs<'_>,
    version: PolicyVersion,
    control: &HostControl<'_>,
) -> String {
    let policy = inputs.policy;
    let mut text = format!("table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\n");
    if inputs.allowed_activity {
        // The later hook sees new connections still standing after filtering. NFLOG never
        // pauses a packet for userspace, even when the daemon has gone away.
        activity_chain(&mut text, inputs);
    }
    if !needs_attribution(policy) {
        text.push_str("}\n");
        return text;
    }
    let skipping = skips(policy);
    if skipping || version == PolicyVersion::V1 {
        route_sets(&mut text, inputs.routes);
    }

    let mut maps: Vec<Vec<String>> = vec![Vec::new(); *LEVELS.end() + 1];
    let mut skipped: Vec<Vec<String>> = vec![Vec::new(); *LEVELS.end() + 1];
    for cgroup in inputs.cgroups {
        let Some((path, level)) = cgroup_entry(policy, cgroup, version) else {
            continue;
        };
        let (verdict, skip) = verdict(policy, cgroup);
        maps[level].push(format!("\"{path}\" : {verdict}"));
        if skip && skipping {
            skipped[level].push(format!("\"{path}\""));
        }
    }
    for level in LEVELS {
        maps[level].sort();
        maps[level].dedup_by(|a, b| a.split(" : ").next() == b.split(" : ").next());
        let _ = write!(text, "\tmap apps{level} {{\n\t\ttype cgroupsv2 : verdict\n");
        if !maps[level].is_empty() {
            let _ = writeln!(text, "\t\telements = {{ {} }}", maps[level].join(", "));
        }
        text.push_str("\t}\n");
        if skipping {
            skipped[level].sort();
            skipped[level].dedup();
            set(
                &mut text,
                &format!("skip{level}"),
                "cgroupsv2",
                "",
                &skipped[level],
            );
        }
    }

    for (index, app) in policy.apps.iter().enumerate() {
        app_sets(&mut text, index, app, inputs.approved);
    }
    for (index, app) in policy.apps.iter().enumerate() {
        app_chain(&mut text, index, app);
    }
    match version {
        PolicyVersion::V1 => output_chain(&mut text, inputs.uid_min, restrictive(policy)),
        PolicyVersion::V2 => output_v2(&mut text, restrictive(policy), control),
    }
    if policy
        .apps
        .iter()
        .any(|app| app.mode == Mode::Limit && !app.domains.is_empty())
    {
        site_ingress(&mut text, inputs.watched);
    }
    if skipping {
        skip_chains(&mut text, version);
    }
    text.push_str("}\n");
    text
}

fn route_sets(text: &mut String, routes: &Routes) {
    let mut tailnet: Vec<Network> = TAILNET
        .iter()
        .filter_map(|text| Network::parse(text))
        .collect();
    tailnet.extend(routes.tailnet.iter().copied());
    set(
        text,
        "tailnet4",
        "ipv4_addr",
        "interval",
        &networks(&tailnet, true),
    );
    set(
        text,
        "tailnet6",
        "ipv6_addr",
        "interval",
        &networks(&tailnet, false),
    );
    set(
        text,
        "lan4",
        "ipv4_addr",
        "interval",
        &networks(&routes.lan, true),
    );
    set(
        text,
        "lan6",
        "ipv6_addr",
        "interval",
        &networks(&routes.lan, false),
    );
}

fn inbound_tuple(flow: &Flow) -> String {
    format!(
        "{} . {} . {} . {}",
        flow.destination, flow.destination_port, flow.source, flow.source_port
    )
}

fn outbound_tuple(flow: &Flow) -> String {
    format!(
        "{} . {} . {} . {}",
        flow.source, flow.source_port, flow.destination, flow.destination_port
    )
}

pub fn input_watch(flow: &Flow, add: bool) -> String {
    let action = if add { "add" } else { "delete" };
    let family = if flow.source.is_ipv4() { 4 } else { 6 };
    format!(
        "{action} element {TABLE} waiting{family} {{ {} }}\n",
        inbound_tuple(flow)
    )
}

pub fn approved_flow(index: usize, flow: &Flow, add: bool) -> String {
    let action = if add { "add" } else { "delete" };
    let family = if flow.source.is_ipv4() { 4 } else { 6 };
    format!(
        "{action} element {TABLE} app{index}_approved{family} {{ {} }}\n",
        outbound_tuple(flow)
    )
}

fn tuple_set(text: &mut String, name: &str, kind: &str, elements: &mut [String]) {
    let _ = writeln!(
        text,
        "\tset {name} {{\n\t\ttype {kind} . inet_service . {kind} . inet_service\n\t\tsize {MAX_INPUT_WATCHES}"
    );
    elements.sort();
    if !elements.is_empty() {
        let _ = writeln!(text, "\t\telements = {{ {} }}", elements.join(", "));
    }
    text.push_str("\t}\n");
}

fn site_ingress(text: &mut String, watched: &[Flow]) {
    for (family, kind) in [(4, "ipv4_addr"), (6, "ipv6_addr")] {
        let mut elements: Vec<_> = watched
            .iter()
            .filter(|flow| flow.source.is_ipv4() == (family == 4))
            .map(inbound_tuple)
            .collect();
        tuple_set(text, &format!("waiting{family}"), kind, &mut elements);
    }
    let _ = writeln!(
        text,
        concat!(
            "\tchain site_input {{\n",
            "\t\ttype filter hook input priority filter; policy accept;\n",
            "\t\tct direction reply ip saddr . tcp sport . ip daddr . tcp dport @waiting4 queue num {0}\n",
            "\t\tct direction reply ip6 saddr . tcp sport . ip6 daddr . tcp dport @waiting6 queue num {0}\n",
            "\t}}",
        ),
        SITE_INPUT_QUEUE
    );
}

fn app_sets(text: &mut String, index: usize, app: &App, approved: &[(usize, Flow)]) {
    if !matches!(app.mode, Mode::Limit | Mode::Except) {
        return;
    }
    set(
        text,
        &format!("app{index}_net4"),
        "ipv4_addr",
        "interval",
        &networks(&app.networks, true),
    );
    set(
        text,
        &format!("app{index}_net6"),
        "ipv6_addr",
        "interval",
        &networks(&app.networks, false),
    );
    if !app.domains.is_empty() {
        for (family, kind) in [(4, "ipv4_addr"), (6, "ipv6_addr")] {
            let mut elements: Vec<_> = approved
                .iter()
                .filter(|(app, flow)| *app == index && flow.source.is_ipv4() == (family == 4))
                .map(|(_, flow)| outbound_tuple(flow))
                .collect();
            tuple_set(
                text,
                &format!("app{index}_approved{family}"),
                kind,
                &mut elements,
            );
        }
    }
}

fn gate_site(text: &mut String, index: usize) {
    let _ = writeln!(
        text,
        "\t\ttcp flags & (syn | rst) != 0 queue num {CLASSIFY_QUEUE}"
    );
    for (family, proto) in [(4, "ip"), (6, "ip6")] {
        let _ = writeln!(
            text,
            "\t\t{proto} saddr . tcp sport . {proto} daddr . tcp dport @app{index}_approved{family} accept"
        );
    }
    let _ = writeln!(text, "\t\tmeta l4proto tcp queue num {CLASSIFY_QUEUE}");
}

fn app_chain(text: &mut String, index: usize, app: &App) {
    if app.mode == Mode::Allow {
        return;
    }
    let _ = writeln!(text, "\tchain app{index} {{");
    match app.mode {
        Mode::Allow => (),
        Mode::Block => log_drop(text, index, "app"),
        Mode::Limit => {
            let _ = writeln!(text, "\t\tip daddr @app{index}_net4 accept");
            let _ = writeln!(text, "\t\tip6 daddr @app{index}_net6 accept");
            if !app.domains.is_empty() {
                gate_site(text, index);
            }
            log_drop(text, index, "sites");
        }
        Mode::Except => {
            let _ = writeln!(text, "\t\tip daddr @app{index}_net4 jump excluded{index}");
            let _ = writeln!(text, "\t\tip6 daddr @app{index}_net6 jump excluded{index}");
            if !app.domains.is_empty() {
                gate_site(text, index);
            }
            text.push_str("\t\taccept\n\t}\n");
            let _ = writeln!(text, "\tchain excluded{index} {{");
            log_drop(text, index, "except");
        }
    }
    text.push_str("\t}\n");
}

fn log_drop(text: &mut String, index: usize, reason: &str) {
    let _ = writeln!(
        text,
        "\t\tlimit rate 20/second burst 50 packets log prefix \"palladium {index} {reason}\" group {LOG_GROUP}"
    );
    text.push_str("\t\tdrop\n");
}

/// The filter: always-open traffic first, then each cgroup level's verdict map, then the queue
/// for user processes in cgroups the table does not know yet.
fn output_chain(text: &mut String, uid_min: u32, restrictive: bool) {
    text.push_str(concat!(
        "\tchain output {\n",
        "\t\ttype filter hook output priority filter; policy accept;\n",
        "\t\toifname \"lo\" accept\n",
    ));
    let _ = writeln!(text, "\t\tmeta skuid < {uid_min} accept");
    text.push_str(concat!(
        "\t\tmeta l4proto { tcp, udp } th dport 53 accept\n",
        "\t\tudp dport { 67, 547 } accept\n",
        "\t\ticmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect, mld2-listener-report } accept\n",
        "\t\tip daddr @tailnet4 accept\n",
        "\t\tip6 daddr @tailnet6 accept\n",
        "\t\tip daddr @lan4 accept\n",
        "\t\tip6 daddr @lan6 accept\n",
        "\t\tip6 daddr fe80::/10 accept\n",
        "\t\tip daddr { 224.0.0.0/4, 255.255.255.255 } accept\n",
        "\t\tip6 daddr ff00::/8 accept\n",
    ));
    app_maps(text);
    let bypass = if restrictive { "" } else { " bypass" };
    let _ = writeln!(
        text,
        "\t\tmeta skuid >= {uid_min} queue num {CLASSIFY_QUEUE}{bypass}"
    );
    text.push_str("\t}\n");
}

fn app_maps(text: &mut String) {
    for level in LEVELS.rev() {
        let _ = writeln!(text, "\t\tsocket cgroupv2 level {level} vmap @apps{level}");
    }
}

fn control_cgroup(path: &str) -> Option<(String, usize)> {
    // Never broaden a control permission to an ancestor of a too-deep service.
    key(path).filter(|&(_, depth)| depth == level(path))
}

fn output_v2(text: &mut String, restrictive: bool, control: &HostControl<'_>) {
    let listeners: Vec<_> = control
        .inbound_tcp
        .iter()
        .filter_map(|(path, port)| control_cgroup(path).map(|(path, depth)| (path, depth, port)))
        .collect();
    if !listeners.is_empty() {
        management_ingress(text, &listeners);
    }
    text.push_str(concat!(
        "\tchain output {\n",
        "\t\ttype filter hook output priority filter; policy accept;\n",
    ));
    if !listeners.is_empty() {
        for (family, ip) in [(4, "ip"), (6, "ip6")] {
            // A normal SYN-ACK has a request socket without a cgroup usable by nft.
            // The input hook checked the listening socket for this conntrack entry.
            let _ = writeln!(
                text,
                "\t\toifname != \"lo\" ct direction reply ct state established tcp flags & (syn | ack | fin | rst) == (syn | ack) {ip} daddr . tcp dport . {ip} saddr . tcp sport . ct id @management{family} accept"
            );
        }
    }
    for (path, depth, port) in listeners {
        let _ = writeln!(
            text,
            "\t\toifname != \"lo\" ct direction reply ct state established tcp sport {port} socket cgroupv2 level {depth} \"{path}\" accept"
        );
    }
    for path in control.dhcp_clients {
        if let Some((path, depth)) = control_cgroup(path) {
            for (family, client, server) in [("ipv4", 68, 67), ("ipv6", 546, 547)] {
                let _ = writeln!(
                    text,
                    "\t\tmeta nfproto {family} udp sport {client} udp dport {server} socket cgroupv2 level {depth} \"{path}\" accept"
                );
            }
        }
    }
    app_maps(text);
    text.push_str(concat!(
        "\t\tip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } jump kernel_control\n",
        "\t\tip6 hoplimit 1 ip6 daddr ff02::16 icmpv6 type mld2-listener-report jump kernel_control\n",
    ));
    let bypass = if restrictive { "" } else { " bypass" };
    let _ = writeln!(text, "\t\tqueue num {CLASSIFY_QUEUE}{bypass}");
    text.push_str(concat!(
        "\t}\n",
        "\tchain kernel_control {\n",
        // A missing socket owner makes the meta expression fail. A userspace-owned
        // socket, including UID 0, returns to output for normal attribution.
        "\t\tmeta skuid 0-4294967294 return\n",
        "\t\taccept\n",
        "\t}\n",
    ));
}

fn management_ingress(text: &mut String, listeners: &[(String, usize, &NonZeroU16)]) {
    for (family, ip) in [(4, "ip"), (6, "ip6")] {
        let _ = writeln!(
            text,
            concat!(
                "\tset management{family} {{\n",
                "\t\ttypeof {ip} saddr . tcp sport . {ip} daddr . tcp dport . ct id\n",
                "\t\tflags dynamic,timeout\n",
                "\t\ttimeout 30s\n",
                "\t\tsize 4096\n",
                "\t}}",
            ),
            family = family,
            ip = ip,
        );
    }
    text.push_str(concat!(
        "\tchain management_input {\n",
        "\t\ttype filter hook input priority filter; policy accept;\n",
    ));
    for (path, depth, port) in listeners {
        for (family, ip) in [(4, "ip"), (6, "ip6")] {
            let _ = writeln!(
                text,
                "\t\tiifname != \"lo\" ct direction original ct state new tcp flags & (syn | ack | fin | rst) == syn tcp dport {port} socket cgroupv2 level {depth} \"{path}\" update @management{family} {{ {ip} saddr . tcp sport . {ip} daddr . tcp dport . ct id }}"
            );
        }
    }
    text.push_str("\t}\n");
}

/// Skip Exit Node: mark the app's internet packets with tailscaled's bypass mark so they are
/// routed by the main table, and give them the outgoing interface's address instead of the
/// tailnet address the socket picked while the exit node route was in place.
fn skip_chains(text: &mut String, version: PolicyVersion) {
    text.push_str(concat!(
        "\tchain route {\n",
        "\t\ttype route hook output priority mangle; policy accept;\n",
        "\t\tip daddr @tailnet4 return\n",
        "\t\tip6 daddr @tailnet6 return\n",
        "\t\tip daddr @lan4 return\n",
        "\t\tip6 daddr @lan6 return\n",
    ));
    if version == PolicyVersion::V2 {
        text.push_str(concat!(
            "\t\toifname \"lo\" return\n",
            "\t\tip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return\n",
            "\t\tip6 daddr { fe80::/10, ff00::/8 } return\n",
        ));
    }
    for level in LEVELS.rev() {
        let _ = writeln!(
            text,
            "\t\tsocket cgroupv2 level {level} @skip{level} meta mark set meta mark & {MARK_MASK} | {BYPASS_MARK}"
        );
    }
    text.push_str("\t}\n");
    let _ = write!(
        text,
        concat!(
            "\tchain postrouting {{\n",
            "\t\ttype nat hook postrouting priority srcnat; policy accept;\n",
            "\t\tmeta mark & 0x00ff0000 == {mark} oifname != \"tailscale*\" ip saddr 100.64.0.0/10 masquerade\n",
            "\t\tmeta mark & 0x00ff0000 == {mark} oifname != \"tailscale*\" ip6 saddr fd7a:115c:a1e0::/48 masquerade\n",
            "\t}}\n",
        ),
        mark = BYPASS_MARK,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use palladium_firewall::rules::Rules;

    fn policy(json: &str) -> Policy {
        serde_json::from_str::<Rules>(json)
            .expect("document")
            .validate()
            .expect("valid")
    }

    fn cgroup(path: &str, app_id: Option<&str>, executable: Option<&str>) -> Cgroup {
        Cgroup {
            path: path.into(),
            app_ids: app_id.map(Into::into).into_iter().collect(),
            executable: executable.map(Into::into),
        }
    }

    const APP: &str = "user.slice/user-1000.slice/user@1000.service/app.slice";

    #[test]
    fn an_empty_policy_leaves_an_empty_table() {
        let text = generate(&Inputs {
            policy: &Policy::default(),
            routes: &Routes::default(),
            cgroups: &[],
            uid_min: 1000,
            allowed_activity: false,
            activity_apps: &BTreeMap::new(),
            watched: &[],
            approved: &[],
        });
        assert_eq!(
            text,
            "table inet palladium\ndelete table inet palladium\ntable inet palladium {\n}\n"
        );
    }

    #[test]
    fn blocks_limits_and_skips() {
        let policy = policy(
            r#"{"apps":[
                {"app":"firefox","mode":"limit","sites":["example.com","192.0.2.0/24"],"skip_exit":true},
                {"app":"/usr/bin/curl","mode":"block"},
                {"app":"thunderbird","mode":"allow"}]}"#,
        );
        let routes = Routes {
            tailnet: vec![Network::parse("10.20.0.0/16").expect("net")],
            lan: vec![Network::parse("192.168.1.0/24").expect("net")],
        };
        let cgroups = [
            cgroup(
                &format!("{APP}/app-gnome-firefox-1.scope"),
                Some("firefox"),
                Some("/usr/lib/firefox/firefox"),
            ),
            cgroup(
                "user.slice/user-1000.slice/session-2.scope",
                None,
                Some("/usr/bin/curl"),
            ),
            cgroup(
                &format!("{APP}/app-gnome-thunderbird-1.scope"),
                Some("thunderbird"),
                None,
            ),
        ];
        let text = generate(&Inputs {
            policy: &policy,
            routes: &routes,
            cgroups: &cgroups,
            uid_min: 1000,
            allowed_activity: false,
            activity_apps: &BTreeMap::new(),
            watched: &[],
            approved: &[],
        });
        assert!(
            text.contains("elements = { 100.64.0.0/10, 10.20.0.0/16 }"),
            "{text}"
        );
        assert!(text.contains("elements = { 192.168.1.0/24 }"));
        assert!(text.contains(&format!("elements = {{ \"{APP}/app-gnome-firefox-1.scope\" : jump app0, \"{APP}/app-gnome-thunderbird-1.scope\" : accept }}")));
        assert!(
            text.contains(
                "elements = { \"user.slice/user-1000.slice/session-2.scope\" : jump app1 }"
            )
        );
        assert!(text.contains("set skip5 {\n\t\ttype cgroupsv2\n\t\telements = { \"user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-1.scope\" }"));
        assert!(!text.contains("app0_dns4"));
        assert!(text.contains("set app0_net4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { 192.0.2.0/24 }"));
        assert!(text.contains("log prefix \"palladium 1 app\" group 43100\n\t\tdrop"));
        assert!(text.contains("log prefix \"palladium 0 sites\" group 43100"));
        assert!(text.contains("tcp flags & (syn | rst) != 0 queue num 43100\n\t\tip saddr . tcp sport . ip daddr . tcp dport @app0_approved4 accept"));
        assert!(!text.contains("chain app2"));
        assert!(!text.contains("udp sport 53"));
        assert!(text.contains("@waiting4 queue num 43101"));
        assert!(text.contains("meta skuid >= 1000 queue num 43100\n"));
        assert!(text.contains("chain route {"));
        assert!(text.contains("chain postrouting {"));
    }

    #[test]
    fn a_shared_unit_is_in_the_table_only_without_rules_for_paths() {
        let unit = "user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service";
        let shared = cgroup(unit, None, None);
        let by_id = policy(r#"{"apps":[{"app":"org.example.App","mode":"block"}]}"#);
        assert!(add_cgroup(&by_id, &shared).is_some());
        let by_path = policy(r#"{"apps":[{"app":"/usr/bin/curl","mode":"block"}]}"#);
        assert_eq!(add_cgroup(&by_path, &shared), None);
    }

    #[test]
    fn deep_cgroups_use_their_ancestor() {
        let deep = "a/b/c/d/e/f/g/h/i/j/k/l";
        assert_eq!(key(deep), Some(("a/b/c/d/e/f/g/h/i/j".into(), 10)));
        assert_eq!(key("user.slice"), None);
        assert_eq!(key("a/b\"c"), None);
        // An entry for one of these would decide for every app below it.
        assert_eq!(key(APP), None);
        assert_eq!(key("user.slice/user-1000.slice/user@1000.service"), None);
        let policy = policy(r#"{"apps":[{"app":"/usr/bin/curl","mode":"block"}]}"#);
        let added = add_cgroup(
            &policy,
            &cgroup(
                "user.slice/user-1000.slice/session-2.scope",
                None,
                Some("/usr/bin/curl"),
            ),
        );
        assert_eq!(
            added.as_deref(),
            Some(
                "add element inet palladium apps3 { \"user.slice/user-1000.slice/session-2.scope\" : jump app0 }\n"
            )
        );
    }

    #[test]
    fn v2_queues_path_sensitive_cgroups_instead_of_granting_a_shared_session() {
        let session = "user.slice/user-1000.slice/session-2.scope";
        let allowed = cgroup(session, None, Some("/usr/bin/wget"));
        let blocked = cgroup(session, None, Some("/usr/bin/curl"));
        let desktop = cgroup(
            &format!("{APP}/app-other-1.scope"),
            Some("other"),
            Some("/usr/bin/wget"),
        );
        let safe = cgroup(
            &format!("{APP}/app-safe-1.scope"),
            Some("safe"),
            Some("/usr/bin/curl"),
        );
        let policy = policy(
            r#"{"apps":[{"app":"/usr/bin/curl","mode":"block"},{"app":"safe","mode":"allow"}]}"#,
        );
        for owner in [&allowed, &blocked, &desktop] {
            assert!(add_cgroup(&policy, owner).is_some());
            assert!(add_cgroup_for_version(&policy, owner, PolicyVersion::V2).is_none());
        }
        assert!(
            add_cgroup_for_version(&policy, &safe, PolicyVersion::V2)
                .expect("desktop rule precedes executable rules")
                .ends_with(" : accept }\n")
        );
    }

    #[test]
    fn v2_control_is_scoped_and_skip_routes_do_not_grant_destinations() {
        let policy = policy(
            r#"{"apps":[{"app":"desktop","mode":"limit","sites":["192.168.0.1","site.test"],"skip_exit":true}]}"#,
        );
        let inputs = Inputs {
            policy: &policy,
            routes: &Routes::default(),
            cgroups: &[],
            uid_min: 1000,
            allowed_activity: false,
            activity_apps: &BTreeMap::new(),
            watched: &[],
            approved: &[],
        };
        let control = HostControl {
            inbound_tcp: &[(
                "system.slice/sshd.service",
                NonZeroU16::new(22).expect("port"),
            )],
            dhcp_clients: &["system.slice/network.service", "a/b/c/d/e/f/g/h/i/j/k"],
        };
        let text = generate_for_version(&inputs, PolicyVersion::V2, &control);
        let output = text
            .split_once("\tchain output {")
            .expect("output chain")
            .1
            .split_once("\tchain kernel_control {")
            .expect("kernel control chain")
            .0;
        assert!(output.contains(
            "oifname != \"lo\" ct direction reply ct state established tcp sport 22 socket cgroupv2 level 2 \"system.slice/sshd.service\" accept"
        ));
        assert!(output.contains("tcp flags & (syn | ack | fin | rst) == (syn | ack) ip daddr . tcp dport . ip saddr . tcp sport . ct id @management4 accept"));
        assert!(text.contains("ct direction original ct state new tcp flags & (syn | ack | fin | rst) == syn tcp dport 22 socket cgroupv2 level 2 \"system.slice/sshd.service\" update @management6 { ip6 saddr . tcp sport . ip6 daddr . tcp dport . ct id }"));
        assert!(output.contains("meta nfproto ipv4 udp sport 68 udp dport 67 socket cgroupv2 level 2 \"system.slice/network.service\" accept"));
        assert!(output.contains("meta nfproto ipv6 udp sport 546 udp dport 547 socket cgroupv2 level 2 \"system.slice/network.service\" accept"));
        assert!(!output.contains("a/b/c/d/e/f/g/h/i/j"));
        assert!(!output.contains("@lan"));
        assert!(!output.contains("@tailnet"));
        assert!(!output.contains("dport 53"));
        assert!(!output.contains("meta skuid"));
        assert!(output.contains("vmap @apps2\n\t\tip6 hoplimit 255"));
        assert!(output.ends_with("\t\tqueue num 43100\n\t}\n"));
        assert!(text.contains("meta skuid 0-4294967294 return\n\t\taccept"));
        assert!(text.contains("ip daddr @lan4 return"));
        assert!(text.contains("ip6 daddr @tailnet6 return"));
        assert!(text.contains("oifname \"lo\" return"));
        assert!(text.contains("ip daddr @app0_net4 accept"));
        assert!(text.contains("@waiting4 queue num 43101"));
    }
}
