//! Verify a trusted runtime's OCI configuration and the initial process
//! at its created barrier. The caller must additionally validate the
//! runtime, mounts, hooks and attachment and serialize launch and teardown.
#![cfg(target_os = "linux")]

mod placement;

use std::collections::BTreeSet;

use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Docker,
    Podman,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("The OCI workload does not meet the isolation requirements.")]
    Isolation,
    #[error("The initial process does not match the approved placement.")]
    Placement,
    #[error("A required process or cgroup record is unavailable.")]
    Io(#[from] std::io::Error),
}

/// The host supplies these values from its trusted assignment, independently
/// of the document and process being checked.
pub struct Expected<'a> {
    pub engine: Engine,
    pub owner_uid: u32,
    pub container_id: &'a str,
    pub slice: &'a str,
    pub bundle: &'a str,
}

fn lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Expected<'_> {
    fn valid(&self) -> bool {
        lower_hex(self.container_id, 64)
            && self.owner_uid != u32::MAX
            && self.bundle.starts_with('/')
            && self
                .slice
                .strip_prefix("palladium")
                .and_then(|name| name.strip_suffix(".slice"))
                .is_some_and(|nonce| lower_hex(nonce, 32))
    }

    fn namespaces(&self, linux: &Value, reserved: Option<&str>) -> bool {
        let Some(entries) = linux["namespaces"].as_array() else {
            return false;
        };
        let mut required = BTreeSet::from(["pid", "network", "ipc", "uts", "mount", "cgroup"]);
        for entry in entries {
            let Some(kind) = entry["type"].as_str() else {
                return false;
            };
            if !required.remove(kind) {
                return false;
            }
            if kind == "network" && self.engine == Engine::Podman {
                if let Some(path) = reserved {
                    if entry["path"] != path {
                        return false;
                    }
                    continue;
                }
                let prefix = match self.owner_uid {
                    0 => "/run/netns/netns-".to_owned(),
                    uid => format!("/run/user/{uid}/netns/netns-"),
                };
                let Some(name) = entry["path"]
                    .as_str()
                    .and_then(|path| path.strip_prefix(&prefix))
                else {
                    return false;
                };
                let mut segments = name.split('-');
                if ![8, 4, 4, 4, 12]
                    .into_iter()
                    .all(|length| segments.next().is_some_and(|part| lower_hex(part, length)))
                    || segments.next().is_some()
                {
                    return false;
                }
            } else if !entry["path"].is_null() {
                return false;
            }
        }
        required.is_empty()
    }

    /// Check the common OCI isolation properties before delegating create.
    /// The Podman netns path is checked for its owner and shape here. The
    /// adapter still has to verify the identity of the selected namespace.
    pub fn isolate(&self, document: &Value) -> Result<(), Error> {
        self.check(document, None)
    }

    /// Guest probe only. The caller must independently verify a live reservation.
    #[cfg(any(test, feature = "reservation-probe"))]
    pub fn isolate_reserved(&self, document: &Value, nonce: [u8; 16]) -> Result<(), Error> {
        let token: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        if self.engine != Engine::Podman
            || matches!(self.owner_uid, 0 | 65534 | u32::MAX)
            || nonce == [0; 16]
            || self.slice != format!("palladium{token}.slice")
        {
            return Err(Error::Isolation);
        }
        let path = format!(
            "/run/palladium-rootless/netns/{}/{token}/net",
            self.owner_uid
        );
        self.check(document, Some(&path))
    }

    fn check(&self, document: &Value, reserved: Option<&str>) -> Result<(), Error> {
        let driver = match self.engine {
            Engine::Docker => "docker",
            Engine::Podman => "libpod",
        };
        let process = &document["process"];
        let linux = &document["linux"];
        if !self.valid()
            || linux["cgroupsPath"] != format!("{}:{driver}:{}", self.slice, self.container_id)
            || !self.namespaces(linux, reserved)
            || process["noNewPrivileges"] != true
            || process["capabilities"].as_object().is_none_or(|caps| {
                caps.values()
                    .any(|set| set.as_array().is_none_or(|values| !values.is_empty()))
            })
            || !linux["devices"].is_null()
            || linux["seccomp"]["defaultAction"] != "SCMP_ACT_ERRNO"
        {
            return Err(Error::Isolation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SLICE: &str = "palladium11111111111111111111111111111111.slice";

    fn docker() -> (Expected<'static>, Value) {
        let expected = Expected {
            engine: Engine::Docker,
            owner_uid: 0,
            container_id: ID,
            slice: SLICE,
            bundle: "/bundle",
        };
        let spec = json!({
            "linux":{
                "seccomp":{"defaultAction":"SCMP_ACT_ERRNO"},
                "cgroupsPath":format!("{SLICE}:docker:{ID}"),
                "namespaces":[{"type":"network"},{"type":"pid"},{"type":"ipc"},{"type":"uts"},{"type":"mount"},{"type":"cgroup"}]
            },
            "process":{"noNewPrivileges":true,"capabilities":{}}
        });
        (expected, spec)
    }

    #[test]
    fn refuses_unsafe_or_unbound_specs() {
        let (expected, doc) = docker();
        expected.isolate(&doc).unwrap();
        for (path, value) in [
            ("/linux/cgroupsPath", json!("system.slice")),
            ("/linux/seccomp/defaultAction", json!("SCMP_ACT_ALLOW")),
            ("/process/noNewPrivileges", json!(false)),
            (
                "/process/capabilities",
                json!({"effective":["CAP_NET_RAW"]}),
            ),
            (
                "/linux/namespaces/0",
                json!({"type":"network","path":"/proc/1/ns/net"}),
            ),
            ("/linux/namespaces/0", json!({"type":"pid"})),
        ] {
            let mut other = doc.clone();
            *other.pointer_mut(path).unwrap() = value;
            assert!(expected.isolate(&other).is_err());
        }
        let mut devices = doc.clone();
        devices["linux"]["devices"] = json!([{"path":"/dev/test"}]);
        assert!(expected.isolate(&devices).is_err());
    }

    #[test]
    fn only_probe_accepts_exact_reserved_owner_and_slice() {
        let (mut expected, mut doc) = docker();
        let nonce = [0x11; 16];
        expected.engine = Engine::Podman;
        expected.owner_uid = 1000;
        doc["linux"]["cgroupsPath"] = json!(format!("{SLICE}:libpod:{ID}"));
        doc["linux"]["namespaces"][0]["path"] =
            json!("/run/palladium-rootless/netns/1000/11111111111111111111111111111111/net");
        assert!(expected.isolate(&doc).is_err());
        expected.isolate_reserved(&doc, nonce).unwrap();
        assert!(expected.isolate_reserved(&doc, [0x22; 16]).is_err());
        expected.owner_uid = 1001;
        assert!(expected.isolate_reserved(&doc, nonce).is_err());
        expected.owner_uid = 1000;
        doc["process"]["noNewPrivileges"] = json!(false);
        assert!(expected.isolate_reserved(&doc, nonce).is_err());
    }

    #[test]
    fn scopes_podman_namespace_to_owner() {
        let (mut expected, mut doc) = docker();
        expected.engine = Engine::Podman;
        doc["linux"]["cgroupsPath"] = json!(format!("{SLICE}:libpod:{ID}"));
        let suffix = "netns/netns-01234567-1234-1234-1234-0123456789ab";
        for (owner, prefix) in [(0, "/run"), (1000, "/run/user/1000")] {
            doc["linux"]["namespaces"][0]["path"] = json!(format!("{prefix}/{suffix}"));
            expected.owner_uid = owner;
            expected.isolate(&doc).unwrap();
            expected.owner_uid = 1001;
            assert!(expected.isolate(&doc).is_err());
        }
    }

    #[test]
    fn requires_stopped_init_bound_to_expected_bundle() {
        let (expected, _) = docker();
        for (status, bundle, id) in [
            ("running", "/bundle", ID),
            ("created", "/other", ID),
            ("created", "/bundle", "different"),
        ] {
            let state = json!({"status":status,"bundle":bundle,"pid":2,"id":id});
            assert!(matches!(expected.placement(&state), Err(Error::Placement)));
        }
    }
}
