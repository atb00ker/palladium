//! Optional evidence for a fresh version 2 barrier. Never an admission or
//! evidence that guard installation finished.
use std::net::IpAddr;

use palladium_firewall::rules::Network;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::Error;
use crate::linux::managed::require;
use crate::linux::peer::Identity;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ipam {
    ipv4_subnet: String,
    ipv4_gateway: String,
    ipv6_subnet: String,
    ipv6_gateway: String,
}

fn pool(subnet: &str, gateway: &str) -> Result<Network, Error> {
    let network = Network::parse(subnet).ok_or(Error::Approval)?;
    let address: IpAddr = gateway.parse().map_err(|_| Error::Approval)?;
    require(
        network.to_string() == subnet
            && address.to_string() == gateway
            && network.contains(address),
    )?;
    Ok(network)
}

impl Ipam {
    // Omission belongs only to version 1. Explicit null is never valid.
    pub(super) fn present<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Self>, D::Error> {
        Self::deserialize(input).map(Some)
    }

    pub(super) fn validate(version: u8, ipam: Option<&Self>) -> Result<(), Error> {
        match (version, ipam) {
            (1, None) => Ok(()),
            (2, Some(pairs)) => require(
                pool(&pairs.ipv4_subnet, &pairs.ipv4_gateway)?.is_ipv4()
                    && !pool(&pairs.ipv6_subnet, &pairs.ipv6_gateway)?.is_ipv4(),
            ),
            _ => Err(Error::Approval),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Evidence {
    generation: u64,
    plan_digest: [u8; 32],
    // Observed only. Neither st_dev nor st_ino guarantees continuity across boots.
    store: Identity,
    docker_digest: String,
}

impl Evidence {
    pub(super) fn new(generation: u64, source: &[u8], snapshot: (Identity, String)) -> Self {
        Self {
            generation,
            plan_digest: Sha256::digest(source).into(),
            store: snapshot.0,
            docker_digest: snapshot.1,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::linux::managed::Approval;

    fn configured() -> Value {
        let request: Value = serde_json::from_str(include_str!(
            "../../../../inventory/tests/fixtures/docker-snapshot.json"
        ))
        .unwrap();
        json!({
            "version": 2, "ipam": request["ipam"], "instance": "managed",
            "image_id": "a".repeat(64), "network": "dedicated",
            "plan": {
                "engine":"docker", "owner_uid":1000, "home":"/home/managed",
                "target":{"kind":"container", "id":"b".repeat(64)},
                "container_id":"c".repeat(64), "nonce":vec![1_u8;16], "generation":17,
                "rule":{"mode":"limit","sites":["192.0.2.1"]}
            }
        })
    }

    fn accepted(value: &Value) -> bool {
        Approval::parse(&serde_json::to_vec(value).unwrap()).is_ok()
    }

    #[test]
    fn v2_approval_rejects_positional_structs_and_duplicates() {
        let value = configured();
        let ipam = &value["ipam"];
        let plan = &value["plan"];
        let v1 = json!([
            1,
            value["instance"],
            value["image_id"],
            value["network"],
            plan
        ]);
        assert!(accepted(&v1));
        assert!(!accepted(&json!([
            2,
            value["instance"],
            value["image_id"],
            value["network"],
            plan,
            ipam
        ])));
        for (path, positional) in [
            (
                "/ipam",
                json!([
                    ipam["ipv4_subnet"],
                    ipam["ipv4_gateway"],
                    ipam["ipv6_subnet"],
                    ipam["ipv6_gateway"]
                ]),
            ),
            (
                "/plan",
                json!([
                    plan["engine"],
                    plan["owner_uid"],
                    plan["home"],
                    plan["target"],
                    plan["container_id"],
                    plan["nonce"],
                    plan["generation"],
                    plan["rule"]
                ]),
            ),
            ("/plan/target", json!(["container", plan["target"]["id"]])),
            ("/plan/rule", json!(["limit", ["192.0.2.1"]])),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(path).unwrap() = positional;
            assert!(!accepted(&changed), "{path}");
        }
        let duplicate = value.to_string().replace(
            r#""ipv4_gateway":"#,
            r#""ipv4_gateway":"192.0.2.161","ipv4_gateway":"#,
        );
        assert!(Approval::parse(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn only_v2_requires_the_explicit_pairs() {
        let mut approval = configured();
        assert!(accepted(&approval));
        approval["version"] = json!(3);
        assert!(!accepted(&approval));
        approval["version"] = json!(1);
        assert!(!accepted(&approval));
        approval["ipam"] = Value::Null;
        assert!(!accepted(&approval));
        approval.as_object_mut().unwrap().remove("ipam");
        assert!(accepted(&approval));
        approval["version"] = json!(2);
        assert!(!accepted(&approval));
    }

    #[test]
    fn pairs_must_be_canonical_complete_and_contained() {
        for (field, value) in [
            ("ipv4_gateway", "192.0.2.10"),
            ("ipv4_subnet", "192.0.2.133/25"),
            ("ipv4_subnet", "192.0.2.128/025"),
            ("ipv4_gateway", "2001:db8:40::8"),
            ("ipv6_gateway", "2001:0db8:40::8"),
            ("ipv6_gateway", "2001:db8:41::8"),
            ("ipv6_subnet", "2001:db8:40::8/56"),
            ("ipv6_subnet", "2001:db8:40::/129"),
            ("other", "value"),
        ] {
            let mut approval = configured();
            approval["ipam"][field] = json!(value);
            assert!(!accepted(&approval), "{field}");
        }
        let mut approval = configured();
        approval["ipam"]
            .as_object_mut()
            .unwrap()
            .remove("ipv4_gateway");
        assert!(!accepted(&approval));
    }

    #[test]
    fn evidence_binds_raw_bytes_generation_and_pinned_store() {
        let source = serde_json::to_vec(&configured()).unwrap();
        let snapshot = ([7, 42], "a".repeat(64));
        let evidence = Evidence::new(17, &source, snapshot.clone());
        assert_eq!(evidence.generation, 17);
        assert_eq!(evidence.store, [7, 42]);
        assert_eq!(evidence.docker_digest, snapshot.1);
        let mut changed = source;
        changed.push(b'\n');
        assert_ne!(
            evidence.plan_digest,
            Evidence::new(17, &changed, snapshot).plan_digest
        );
    }
}
