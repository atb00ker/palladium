use std::collections::BTreeMap;
use std::net::IpAddr;

use palladium_firewall::contract::v2::Rule;
use palladium_firewall::rules::{Mode, Network};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::Error;

// Keep the kernel trie bounded, including two separate family defaults.
const MAX_SITES: usize = 256;
type Key = [u8; 24];

pub(crate) struct Policy(BTreeMap<Key, u8>);

fn key(network: Network) -> Key {
    // LPM prefix length is native-endian, followed by family and network-order bytes.
    let mut bytes = [0; 24];
    bytes[..4].copy_from_slice(&(8 + u32::from(network.prefix)).to_ne_bytes());
    match network.address {
        IpAddr::V4(address) => {
            bytes[4] = 4;
            bytes[5..9].copy_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            bytes[4] = 6;
            bytes[5..21].copy_from_slice(&address.octets());
        }
    }
    bytes
}

pub(crate) fn bytes<const N: usize>(value: &Value) -> Result<[u8; N], Error> {
    let parts = value
        .as_array()
        .filter(|parts| parts.len() == N)
        .ok_or(Error::Mismatch)?;
    let mut result = [0; N];
    for (byte, part) in result.iter_mut().zip(parts) {
        let digits = part
            .as_str()
            .and_then(|text| text.strip_prefix("0x"))
            .ok_or(Error::Mismatch)?;
        *byte = u8::from_str_radix(digits, 16).map_err(|_| Error::Mismatch)?;
    }
    Ok(result)
}

impl Policy {
    // Read the immutable map back from the kernel. A pin name alone does not
    // prove the complete set of prefixes or their allow/drop values.
    pub(crate) fn verify(&self, dump: &Value) -> Result<(), Error> {
        let mut missing = self.0.clone();
        for row in dump.as_array().ok_or(Error::Mismatch)? {
            let key: Key = bytes(&row["key"])?;
            let [action] = bytes(&row["value"])?;
            if missing.remove(&key) != Some(action) {
                return Err(Error::Mismatch);
            }
        }
        if !missing.is_empty() {
            return Err(Error::Mismatch);
        }
        Ok(())
    }

    pub(crate) fn compile(rule: &Rule) -> Result<Self, Error> {
        if rule.sites.len() > MAX_SITES
            || rule.sites.is_empty() != matches!(rule.mode, Mode::Block | Mode::Allow)
        {
            return Err(Error::InvalidPolicy);
        }
        let default = u8::from(matches!(rule.mode, Mode::Allow | Mode::Except));
        let mut entries = BTreeMap::new();
        for site in ["0.0.0.0/0", "::/0"] {
            let network = Network::parse(site).ok_or(Error::InvalidPolicy)?;
            entries.insert(key(network), default);
        }
        for site in &rule.sites {
            if site.len() > 64 {
                return Err(Error::UnsupportedSite);
            }
            let network = Network::parse(site).ok_or(Error::UnsupportedSite)?;
            entries.insert(key(network), 1 - default);
        }
        Ok(Self(entries))
    }

    pub(crate) fn digest(&self, hash: &mut Sha256) {
        for (key, action) in &self.0 {
            hash.update(key);
            hash.update([*action]);
        }
    }

    pub(crate) fn batch(&self, map: &str) -> String {
        let mut batch = String::new();
        for (key, action) in &self.0 {
            batch.push_str(&format!("map update pinned {map} key"));
            for byte in key {
                batch.push(' ');
                batch.push_str(&byte.to_string());
            }
            batch.push_str(&format!(" value {action} noexist\n"));
        }
        batch.push_str(&format!("map freeze pinned {map}\n"));
        batch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(mode: Mode, sites: &[&str]) -> Result<Policy, Error> {
        Policy::compile(&Rule {
            mode,
            sites: sites.iter().map(|site| (*site).into()).collect(),
        })
    }

    #[test]
    fn encodes_families_masks_and_defaults() {
        for (mode, default) in [(Mode::Limit, 0), (Mode::Except, 1)] {
            let entries = compile(mode, &["192.0.2.3/24", "2001:db8::1/128"])
                .unwrap()
                .0;
            assert_eq!(entries.len(), 4);
            for site in ["0.0.0.0/0", "::/0"] {
                assert_eq!(entries[&key(Network::parse(site).unwrap())], default);
            }
            let ipv4 = key(Network::parse("192.0.2.0/24").unwrap());
            assert_eq!(&ipv4[..4], &32u32.to_ne_bytes());
            assert_eq!(&ipv4[4..9], &[4, 192, 0, 2, 0]);
            assert_eq!(entries[&ipv4], 1 - default);
            let ipv6 = key(Network::parse("2001:db8::1").unwrap());
            assert_eq!(&ipv6[..4], &136u32.to_ne_bytes());
            assert_eq!(ipv6[4], 6);
            assert_eq!(ipv6[20], 1);
            assert_eq!(entries[&ipv6], 1 - default);
        }
    }

    #[test]
    fn explicit_zero_only_overrides_one_family() {
        let entries = compile(Mode::Except, &["0.0.0.0/0"]).unwrap().0;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[&key(Network::parse("0.0.0.0/0").unwrap())], 0);
        assert_eq!(entries[&key(Network::parse("::/0").unwrap())], 1);
        for (mode, action) in [(Mode::Allow, 1), (Mode::Block, 0)] {
            assert!(
                compile(mode, &[])
                    .unwrap()
                    .0
                    .values()
                    .all(|value| *value == action)
            );
            assert!(compile(mode, &["192.0.2.1"]).is_err());
        }
    }

    #[test]
    fn verifies_every_prefix_and_action() {
        let policy = compile(Mode::Limit, &["192.0.2.0/24"]).unwrap();
        let mut rows: Vec<_> = policy
            .0
            .iter()
            .map(|(key, value)| {
                let bytes = key.map(|byte| format!("0x{byte:02x}"));
                serde_json::json!({"key":bytes,"value":[format!("0x{value:02x}")]})
            })
            .collect();
        rows.reverse();
        policy.verify(&Value::Array(rows.clone())).unwrap();
        let last = rows.pop().unwrap();
        assert!(policy.verify(&Value::Array(rows.clone())).is_err());
        rows.push(rows[0].clone());
        assert!(policy.verify(&Value::Array(rows.clone())).is_err());
        rows[2] = last;
        rows[2]["value"] = serde_json::json!(["0x02"]);
        assert!(policy.verify(&Value::Array(rows)).is_err());
    }

    #[test]
    fn refuses_unsupported_or_partial_lists() {
        for mode in [Mode::Limit, Mode::Except] {
            for sites in [
                &[][..],
                &["site.test", "192.0.2.1"],
                &["::/129"],
                &["::"; 257],
            ] {
                assert!(compile(mode, sites).is_err());
            }
        }
    }
}
