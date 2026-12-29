//! What the helper reads from and runs on the host: `nft`, `ip`, the kernel and cgroup
//! requirements, `UID_MIN`, and logind's view of the caller's session.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::state::{Routes, local_size};
use palladium_firewall::rules::Network;

/// Runs `nft -f -` with the given commands as one transaction.
pub fn nft(commands: &str) -> Result<(), String> {
    let mut child = Command::new("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot run nft: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(commands.as_bytes())
            .map_err(|error| format!("cannot write to nft: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("nft failed: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        // nft can echo the contents of a failed rule, including connection destinations.
        Err(format!(
            "nftables rejected the firewall transaction ({}).",
            output.status
        ))
    }
}

/// Whether the kernel holds Palladium's table and, with `rules`, the chain that decides.
pub fn table_loaded(rules: bool) -> bool {
    let what: &[&str] = if rules {
        &["list", "chain", "inet", "palladium", "output"]
    } else {
        &["list", "table", "inet", "palladium"]
    };
    Command::new("/usr/sbin/nft")
        .args(what)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Removes only the table belonging to Palladium.
pub fn remove_table() -> Result<(), String> {
    nft("add table inet palladium\ndelete table inet palladium\n")
}

pub fn tailscale_exit_active() -> bool {
    Path::new("/run/tailscale/tailscaled.sock").exists()
        && ["-4", "-6"].iter().any(|family| {
            let routes = ip(&[family, "-j", "route", "show", "table", "52"]);
            serde_json::from_str::<Vec<serde_json::Value>>(&routes).is_ok_and(|routes| {
                routes.iter().any(|route| {
                    route["dst"].as_str().is_some_and(|destination| {
                        matches!(destination, "default" | "0.0.0.0/0" | "::/0")
                    }) && route["dev"]
                        .as_str()
                        .is_some_and(|dev| dev.starts_with("tailscale"))
                })
            })
        })
}

/// The unified cgroup hierarchy and a kernel with `socket cgroupv2` matching (5.13).
pub fn requirements(cgroup_root: &Path) -> Result<(), String> {
    if !cgroup_root.join("cgroup.controllers").is_file() {
        return Err(format!(
            "{} is not the unified cgroup v2 hierarchy; the Palladium firewall needs cgroup v2",
            cgroup_root.display()
        ));
    }
    let release =
        fs::read_to_string("/proc/sys/kernel/osrelease").map_err(|error| error.to_string())?;
    if !kernel_supported(&release) {
        return Err(format!(
            "kernel {} is older than 5.13; the Palladium firewall needs 5.13 or later",
            release.trim()
        ));
    }
    Ok(())
}

pub fn kernel_supported(release: &str) -> bool {
    let mut numbers = release
        .trim()
        .split(|character: char| !character.is_ascii_digit());
    let major: u32 = numbers
        .next()
        .and_then(|number| number.parse().ok())
        .unwrap_or(0);
    let minor: u32 = numbers
        .next()
        .and_then(|number| number.parse().ok())
        .unwrap_or(0);
    (major, minor) >= (5, 13)
}

/// `UID_MIN` from `/etc/login.defs`, 1000 when it is not set.
pub fn uid_min() -> u32 {
    fs::read_to_string("/etc/login.defs")
        .ok()
        .and_then(|text| login_defs_uid_min(&text))
        .unwrap_or(1000)
}

fn login_defs_uid_min(text: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("UID_MIN"))
            .then(|| words.next()?.parse().ok())
            .flatten()
    })
}

pub fn dns_resolvers() -> Vec<std::net::IpAddr> {
    let resolv = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    resolv
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            if columns.next()? != "nameserver" {
                return None;
            }
            columns.next()?.split('%').next()?.parse().ok()
        })
        .take(3)
        .collect()
}

/// The tailnet routes tailscaled installed in table 52 (peers and accepted subnet routes, not the
/// exit node's default route) and the directly connected LAN subnets of the main table.
pub fn routes() -> Routes {
    let mut routes = Routes::default();
    let own = parse_addresses(&ip(&["-j", "address", "show"]));
    let tailscale = Path::new("/run/tailscale/tailscaled.sock").exists();
    for family in ["-4", "-6"] {
        if tailscale {
            let tailnet = ip(&[family, "-j", "route", "show", "table", "52"]);
            routes.tailnet.extend(parse_routes(&tailnet, None));
        }
        let main = ip(&[family, "-j", "route", "show", "table", "main"]);
        routes.lan.extend(parse_routes(&main, Some(&own)));
    }
    routes
        .tailnet
        .sort_by_key(|network| (network.address, network.prefix));
    routes
        .lan
        .sort_by_key(|network| (network.address, network.prefix));
    routes
}

fn ip(arguments: &[&str]) -> String {
    let Ok(output) = Command::new("/usr/sbin/ip")
        .args(arguments)
        .stderr(Stdio::null())
        .output()
    else {
        return String::new();
    };
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A local snapshot for reporting default network changes. Activity only stores the event type.
pub fn default_routes() -> Option<[BTreeSet<String>; 2]> {
    Some([
        route_identity(&ip(&["-4", "-j", "route", "show", "default"]))?,
        route_identity(&ip(&["-6", "-j", "route", "show", "default"]))?,
    ])
}

fn route_identity(json: &str) -> Option<BTreeSet<String>> {
    let routes = serde_json::from_str::<Vec<serde_json::Value>>(json).ok()?;
    routes
        .into_iter()
        .map(|route| {
            // A router advertisement's lifetime counts down while its route stays the same.
            let route = route.as_object()?;
            let next_hop = [
                "type", "gateway", "via", "dev", "metric", "nhid", "nexthops",
            ]
            .map(|field| route.get(field));
            serde_json::to_string(&next_hop).ok()
        })
        .collect()
}

pub fn vpn_links() -> Option<BTreeSet<String>> {
    let links = ip(&["-j", "-details", "link", "show", "up"]);
    let links = serde_json::from_str::<Vec<serde_json::Value>>(&links).ok()?;
    Some(
        links
            .iter()
            .filter(|link| {
                matches!(
                    link["linkinfo"]["info_kind"].as_str(),
                    Some("tun" | "wireguard" | "xfrm" | "ipsec" | "ovpn")
                )
            })
            .filter_map(|link| link["ifname"].as_str().map(str::to_owned))
            .collect(),
    )
}

/// The subnet of every address in `ip -j address`, with its interface.
pub fn parse_addresses(json: &str) -> Vec<(String, Network)> {
    let Ok(serde_json::Value::Array(links)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return Vec::new();
    };
    let mut own = Vec::new();
    for link in &links {
        let Some(dev) = link.get("ifname").and_then(|name| name.as_str()) else {
            continue;
        };
        let Some(addresses) = link.get("addr_info").and_then(|list| list.as_array()) else {
            continue;
        };
        for entry in addresses {
            let local = entry.get("local").and_then(|local| local.as_str());
            let prefix = entry.get("prefixlen").and_then(serde_json::Value::as_u64);
            if let (Some(local), Some(prefix)) = (local, prefix)
                && let Some(network) = Network::parse(&format!("{local}/{prefix}"))
            {
                own.push((dev.to_owned(), network));
            }
        }
    }
    own
}

/// Unicast destinations from `ip -j route`, without default routes. With the computer's own
/// addresses, only the networks it is attached to: routes without a gateway that match the subnet
/// of an address on their interface, or that an IPv6 router announced (`ra`), up to a set size,
/// not through a Tailscale interface. Routes that a VPN adds have no gateway either, and may
/// cover most of the internet.
pub fn parse_routes(json: &str, own: Option<&[(String, Network)]>) -> Vec<Network> {
    let Ok(serde_json::Value::Array(entries)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| {
            entry
                .get("type")
                .and_then(|kind| kind.as_str())
                .is_none_or(|kind| kind == "unicast")
        })
        .filter_map(|entry| {
            let destination = entry.get("dst").and_then(|dst| dst.as_str())?;
            if destination == "default" {
                return None;
            }
            let network = Network::parse(destination)
                .filter(|network| network.prefix > 0 && !network.address.is_multicast())?;
            match own {
                Some(own) => attached(entry, network, own).then_some(network),
                None => entry["dev"]
                    .as_str()
                    .is_some_and(|dev| dev.starts_with("tailscale"))
                    .then_some(network),
            }
        })
        .collect()
}

fn attached(entry: &serde_json::Value, network: Network, own: &[(String, Network)]) -> bool {
    let text = |key: &str| entry.get(key).and_then(|value| value.as_str());
    let Some(dev) = text("dev") else {
        return false;
    };
    entry.get("gateway").is_none()
        && !dev.starts_with("tailscale")
        && local_size(&network)
        && (text("protocol") == Some("ra")
            || own
                .iter()
                .any(|(name, subnet)| name == dev && *subnet == network))
}

/// Whether a caller sits at the device: its own logind session is local, or, for processes of
/// a user's service manager (desktop apps), the user has a local session. Anything else (an SSH
/// login, a process outside any session) counts as remote.
pub fn local_caller(pid: u32, uid: u32) -> bool {
    let Ok(cgroup) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return false;
    };
    let sessions = Path::new("/run/systemd/sessions");
    if let Some(session) = cgroup.split('/').find_map(|part| {
        part.trim()
            .strip_prefix("session-")
            .and_then(|rest| rest.strip_suffix(".scope"))
    }) {
        return fs::read_to_string(sessions.join(session)).is_ok_and(|text| local_session(&text));
    }
    if !cgroup.contains(&format!("user@{uid}.service")) {
        return false;
    }
    let Ok(user) = fs::read_to_string(format!("/run/systemd/users/{uid}")) else {
        return false;
    };
    let list = user
        .lines()
        .find_map(|line| line.strip_prefix("SESSIONS="))
        .unwrap_or_default();
    list.split_whitespace().any(|session| {
        fs::read_to_string(sessions.join(session)).is_ok_and(|text| local_session(&text))
    })
}

/// A logind session file of a session on a seat that is not remote.
pub fn local_session(text: &str) -> bool {
    let value = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
    };
    value("REMOTE") != Some("1") && value("SEAT").is_some_and(|seat| !seat.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_lifetime_refresh_is_not_a_network_change() {
        let first = r#"[{"gateway":"fe80::1","dev":"eth0","protocol":"ra","expires":600}]"#;
        let refresh = r#"[{"gateway":"fe80::1","dev":"eth0","protocol":"ra","expires":400}]"#;
        let replaced = r#"[{"gateway":"fe80::2","dev":"eth0","protocol":"ra","expires":600}]"#;
        assert_eq!(route_identity(first), route_identity(refresh));
        assert_ne!(route_identity(first), route_identity(replaced));
    }

    #[test]
    fn kernel_versions() {
        assert!(kernel_supported("6.8.0-1017-azure\n"));
        assert!(kernel_supported("5.13.0"));
        assert!(!kernel_supported("5.10.0-28-amd64"));
        assert!(!kernel_supported("garbage"));
    }

    #[test]
    fn reads_uid_min() {
        assert_eq!(
            login_defs_uid_min("# UID_MIN 5\nUID_MIN\t\t 1000\nUID_MAX 60000\n"),
            Some(1000)
        );
        assert_eq!(login_defs_uid_min("UID_MAX 60000\n"), None);
    }

    #[test]
    fn reads_routes() {
        let table52 = r#"[{"dst":"default","dev":"tailscale0"},{"dst":"100.100.100.100","dev":"tailscale0"},
            {"dst":"10.20.0.0/16","dev":"tailscale0"},{"type":"throw","dst":"127.0.0.0/8"},
            {"dst":"0.0.0.0/0","dev":"tailscale0"},{"dst":"203.0.113.0/24","dev":"unrelated0"}]"#;
        let tailnet: Vec<String> = parse_routes(table52, None)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(tailnet, ["100.100.100.100/32", "10.20.0.0/16"]);
        let main = r#"[{"dst":"default","gateway":"192.168.1.1","dev":"eth0"},
            {"dst":"192.168.1.0/24","dev":"eth0","protocol":"kernel","scope":"link"},
            {"dst":"192.168.2.0/24","dev":"wlan0","protocol":"dhcp","scope":"link"},
            {"dst":"23.0.0.0/8","dev":"wlan0","protocol":"dhcp","scope":"link"},
            {"dst":"2001:db8:1::/64","dev":"eth0","protocol":"ra"},
            {"dst":"100.64.0.0/10","dev":"tailscale0","protocol":"kernel"},
            {"dst":"10.0.0.0/8","gateway":"192.168.1.2","dev":"eth0"},
            {"dst":"ff00::/8","dev":"eth0","protocol":"kernel"},
            {"dst":"0.0.0.0/1","dev":"wg0","scope":"link"},{"dst":"128.0.0.0/1","dev":"wg0","scope":"link"},
            {"dst":"8.0.0.0/7","dev":"wg0","scope":"link"},{"dst":"64.0.0.0/3","dev":"wg0","scope":"link"},
            {"dst":"11.0.0.0/8","dev":"wg0","scope":"link"},{"dst":"2000::/3","dev":"wg0"},
            {"dst":"128.0.0.0/1","dev":"eth1","protocol":"kernel","scope":"link"}]"#;
        let addresses = r#"[
            {"ifname":"eth0","addr_info":[{"local":"192.168.1.5","prefixlen":24}]},
            {"ifname":"wlan0","addr_info":[{"local":"192.168.2.7","prefixlen":24}]},
            {"ifname":"eth1","addr_info":[{"local":"200.1.1.1","prefixlen":1}]},
            {"ifname":"tailscale0","addr_info":[{"local":"100.64.0.1","prefixlen":10}]},
            {"ifname":"wg0","addr_info":[{"local":"10.2.0.2","prefixlen":32}]}]"#;
        let own = parse_addresses(addresses);
        let lan: Vec<String> = parse_routes(main, Some(&own))
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(lan, ["192.168.1.0/24", "192.168.2.0/24", "2001:db8:1::/64"]);
        assert!(parse_routes("not json", Some(&own)).is_empty());
        assert!(parse_addresses("not json").is_empty());
    }

    #[test]
    fn local_sessions() {
        assert!(local_session("TYPE=wayland\nREMOTE=0\nSEAT=seat0\n"));
        assert!(!local_session(
            "TYPE=tty\nREMOTE=1\nREMOTE_HOST=192.0.2.1\n"
        ));
        assert!(!local_session("TYPE=tty\nREMOTE=0\n"));
    }
}
