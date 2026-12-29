use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU16;
use std::path::PathBuf;

use palladium_firewall::packet;
use palladium_firewall::policy::{PolicyDocument, PolicyVersion};
use palladium_firewall::rules::Network;
use palladium_firewall::verdict::{Connection, Scope};
use serde_json::json;

use crate::apps::{Cgroup, Processes};
use crate::netlink::{OWNER, Queue};
use crate::ruleset::{CLASSIFY_QUEUE, HostControl, Inputs, generate_for_version};
use crate::state::Routes;

/// A test-only NFQUEUE consumer for address rules. The surrounding Python fixture owns
/// the disposable namespaces, endpoints and transaction boundaries.
#[test]
#[ignore = "launch via scripts/tests/firewall-linux-v2.py in a disposable Linux guest"]
fn address_policy_queue() {
    let path = PathBuf::from(std::env::var_os("PALLADIUM_V2_FIXTURE").expect("fixture directory"));
    let cgroup_root = fs::read_to_string(path.join("cgroup")).expect("fixture cgroup");
    let rules = json!([
        {"app": path.join("blocked"), "mode": "block"},
        {"app": path.join("allowed"), "mode": "allow"},
        {"app": path.join("management"), "mode": "block"},
        {"app": "desktop", "mode": "limit", "sites": ["192.168.134.2", "fd42:134::2"]},
    ]);
    let policy = |version| {
        serde_json::from_value::<PolicyDocument>(json!({"version": version, "apps": rules}))
            .expect("document")
            .validate()
            .expect("policy")
    };
    let versions = [policy(1), policy(2)];
    let routes = Routes {
        lan: ["192.168.134.0/24", "fd42:134::/64"]
            .into_iter()
            .map(|network| Network::parse(network).expect("LAN network"))
            .collect(),
        ..Routes::default()
    };
    let management = format!("{cgroup_root}/management");
    let control = HostControl {
        inbound_tcp: &[(&management, NonZeroU16::new(19022).expect("port"))],
        dhcp_clients: &[],
    };
    let cgroups = [Cgroup {
        path: format!("{cgroup_root}/desktop"),
        app_ids: vec!["desktop".into()],
        executable: None,
    }];
    for version in &versions {
        let inputs = Inputs {
            policy: version.policy(),
            routes: &routes,
            cgroups: &cgroups,
            uid_min: 1000,
            allowed_activity: false,
            activity_apps: &BTreeMap::new(),
            watched: &[],
            approved: &[],
        };
        let name = match version.version() {
            PolicyVersion::V1 => "v1.nft",
            PolicyVersion::V2 => "v2.nft",
        };
        fs::write(
            path.join(name),
            generate_for_version(&inputs, version.version(), &control),
        )
        .expect("write ruleset");
    }
    let mut queue = Queue::open(CLASSIFY_QUEUE, 0xffff, OWNER).expect("open fixture NFQUEUE");
    let processes = Processes::new();
    fs::write(path.join("ready"), "").expect("announce NFQUEUE readiness");
    loop {
        for packet in queue.receive().expect("receive packet") {
            let allow = packet::parse(&packet.payload).is_some_and(|(flow, _)| {
                let Some(owner) = processes.owner(&flow, packet.uid) else {
                    return false;
                };
                let Some(executable) = owner.executable else {
                    return false;
                };
                let phase = fs::read_to_string(path.join("phase")).expect("fixture phase");
                let active = &versions[usize::from(phase == "v2")];
                let rule = active.policy().lookup(&owner.app_ids, Some(&executable));
                active
                    .verdict_for(
                        rule.map(|(_, app)| app),
                        &Connection {
                            app: None,
                            destination: flow.destination,
                            domain: None,
                            // Version 1 queues internet packets only under this fixture.
                            // The version 2 address decision is independent of route scope.
                            path: Scope::Internet,
                            network: None,
                        },
                    )
                    .verdict
                    .allow
            });
            queue.verdict(packet.id, allow).expect("send verdict");
        }
    }
}
