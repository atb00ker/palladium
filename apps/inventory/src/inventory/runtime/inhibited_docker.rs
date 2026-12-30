//! Private status-only check for the local inhibited-enrollment command.
//! The caller holds the daemon pidfd and socket across this entire observation.
use std::io::{self, Read};
use std::path::Path;

use rustix::process::{geteuid, getuid};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::inventory::config::{Config, Runtime, full_id, identifier};
use crate::inventory::endpoint::Endpoint;
use crate::inventory::runtime::{
    MAX_INSPECT_BYTES, MAX_VERSION_BYTES, SNAPSHOT_LIMIT, Version, decode,
};
use crate::inventory::{CONFIG, Scope, StoppedBinding};

const RUNTIME: &str = "palladium-managed";
const WRAPPER: &str = "/usr/lib/palladium/palladium-rootless-managed";
const FEATURES: &str = "org.opencontainers.runtime-spec.features";
const MAX_FEATURES: usize = 8 * 1024;

#[derive(Deserialize)]
struct Listed {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Labels", default)]
    labels: Value,
}

// A one-off or incomplete Compose row may have no recognized inventory slot.
// Check both raw views before treating this as a standalone workload.
fn standalone(labels: &Value) -> bool {
    labels.is_null()
        || labels.as_object().is_some_and(|fields| {
            fields.iter().all(|(name, value)| {
                value.is_string()
                    && !name.starts_with("com.docker.compose.")
                    && !name.starts_with("io.podman.compose.")
            })
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    uid: u32,
    gid: u32,
    pid: i32,
    socket: [u64; 2],
    instance: String,
    target: String,
    container: String,
    image_id: String,
    network: String,
    home: String,
    slice: String,
}

fn require(condition: bool) -> io::Result<()> {
    condition
        .then_some(())
        .ok_or(io::ErrorKind::PermissionDenied.into())
}

pub(in crate::inventory) async fn verify() -> io::Result<()> {
    require(
        getuid().is_root()
            && geteuid().is_root()
            && std::fs::read_to_string("/proc/self/uid_map")?
                .split_whitespace()
                .eq(["0", "0", "4294967295"]),
    )?;
    let mut bytes = Vec::new();
    io::stdin().take(4097).read_to_end(&mut bytes)?;
    require(bytes.len() <= 4096)?;
    let subject: Subject = serde_json::from_slice(&bytes)?;
    tokio::time::timeout(SNAPSHOT_LIMIT, subject.verify())
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

impl Subject {
    async fn get(&self, endpoint: &Endpoint<'_>, path: &str, limit: usize) -> io::Result<Vec<u8>> {
        Ok(endpoint
            .get_with_peer(path, limit, |peer| {
                require(
                    peer.pid() == Some(self.pid)
                        && peer.uid() == self.uid
                        && peer.gid() == self.gid,
                )
            })
            .await?
            .to_vec())
    }

    async fn verify(&self) -> io::Result<()> {
        require(
            self.pid > 1
                && self.gid != 0
                && full_id(&self.container)
                && full_id(&self.image_id)
                && full_id(&self.target)
                && identifier(&self.instance)
                && identifier(&self.network)
                && self
                    .network
                    .starts_with(|c: char| c.is_ascii_alphanumeric())
                && !matches!(
                    self.network.as_str(),
                    "none" | "host" | "bridge" | "default"
                ),
        )?;
        let scope = Scope::Rootless(Runtime::Docker, self.uid);
        let binding = StoppedBinding {
            scope,
            instance: &self.instance,
            target: &self.target,
            container: &self.container,
        };
        let configured = || {
            let config = Config::read(Path::new(CONFIG))?;
            require(
                config
                    .instances
                    .iter()
                    .filter(|instance| instance.owner_uid == self.uid)
                    .count()
                    == 1,
            )?;
            binding.select(config)
        };
        let instance = configured()?;
        require(
            matches!(instance.bindings.as_slice(), [only] if only.container_id == self.container && only.compose.is_none()),
        )?;
        let endpoint = Endpoint::pin(&instance)?;
        let socket = endpoint.identity_for(scope)?;
        require([socket.0, socket.1] == self.socket)?;
        let version: Version =
            serde_json::from_slice(&self.get(&endpoint, "/version", MAX_VERSION_BYTES).await?)?;
        require(
            version
                .components
                .iter()
                .map(|component| component.name.as_str())
                .filter(|name| matches!(*name, "Engine" | "Podman Engine"))
                .eq(["Engine"]),
        )?;
        let info = self.get(&endpoint, "/info", MAX_INSPECT_BYTES).await?;
        self.runtime(&serde_json::from_slice(&info)?)?;
        let network = format!("/networks/{}", self.network);
        let bridge: Value =
            serde_json::from_slice(&self.get(&endpoint, &network, MAX_INSPECT_BYTES).await?)?;
        require(
            bridge["Name"] == self.network
                && bridge["Driver"] == "bridge"
                && bridge["Scope"] == "local"
                && bridge["Containers"] == json!({}),
        )?;
        let [row]: [Listed; 1] = serde_json::from_slice(
            &self
                .get(&endpoint, "/containers/json?all=1", MAX_INSPECT_BYTES)
                .await?,
        )?;
        require(row.id == self.container && standalone(&row.labels))?;
        let path = format!("/containers/{}/json", self.container);
        let bytes = self.get(&endpoint, &path, MAX_INSPECT_BYTES).await?;
        let observed = decode(&bytes, &self.container)?;
        require(
            observed.slot.is_none()
                && instance.verifies_stopped(&self.target, &self.container, &[observed])?,
        )?;
        self.profile(&serde_json::from_slice(&bytes)?)?;
        require(
            instance.same_configuration(&configured()?)
                && Endpoint::pin(&instance)?.identity_for(scope)? == socket,
        )
    }

    fn runtime(&self, info: &Value) -> io::Result<()> {
        // Moby 26 daemon/info_unix.go exposes probed OCI features as a JSON
        // string in status. They confer no authority. The only configured
        // runtime field allowed alongside status is the exact direct path.
        let alias = &info["Runtimes"][RUNTIME];
        require(
            info["DockerRootDir"] == format!("{}/.local/share/docker", self.home)
                && info["CgroupDriver"] == "systemd"
                && info["CgroupVersion"] == "2"
                && info["SecurityOptions"]
                    .as_array()
                    .is_some_and(|options| options.iter().any(|option| option == "name=rootless"))
                && alias["path"] == WRAPPER,
        )?;
        // The daemon omits status when the advisory features probe is unavailable.
        let Some(status) = alias.get("status") else {
            return require(alias == &json!({"path":WRAPPER}));
        };
        require(
            alias.as_object().is_some_and(|fields| fields.len() == 2)
                && status.as_object().is_some_and(|fields| fields.len() == 1),
        )?;
        let text = status[FEATURES]
            .as_str()
            .filter(|s| s.len() <= MAX_FEATURES)
            .ok_or(io::ErrorKind::InvalidData)?;
        let features: Value = serde_json::from_str(text)?;
        require(
            ["ociVersionMin", "ociVersionMax"]
                .iter()
                .all(|key| features[key].as_str().is_some_and(|s| !s.is_empty())),
        )
    }

    fn profile(&self, row: &Value) -> io::Result<()> {
        let host = &row["HostConfig"];
        let state = &row["State"];
        require(
            row["Image"] == format!("sha256:{}", self.image_id)
                && state["Status"] == "created"
                && state["StartedAt"] == "0001-01-01T00:00:00Z"
                && state["Pid"] == 0
                && ["Running", "Paused", "Dead", "Restarting"]
                    .iter()
                    .all(|key| state[key] == false)
                && host["Runtime"] == RUNTIME
                && host["CgroupParent"] == self.slice
                && host["NetworkMode"] == self.network
                && row["NetworkSettings"]["Networks"]
                    .as_object()
                    .is_some_and(|networks| {
                        networks.len() == 1 && networks.contains_key(&self.network)
                    })
                && host["RestartPolicy"]["Name"] == "no"
                && host["AutoRemove"] == false
                && host["CgroupnsMode"] == "private"
                && host["IpcMode"] == "private"
                && host["PidMode"] == ""
                && host["UTSMode"] == ""
                && host["Privileged"] == false
                && host["CapDrop"] == json!(["ALL"])
                && (host["SecurityOpt"] == json!(["no-new-privileges"])
                    || host["SecurityOpt"] == json!(["no-new-privileges:true"]))
                && [
                    "CapAdd",
                    "Binds",
                    "Devices",
                    "DeviceRequests",
                    "DeviceCgroupRules",
                    "VolumesFrom",
                ]
                .iter()
                .all(|key| matches!(host.get(key), Some(Value::Null)) || host[key] == json!([]))
                && host["PublishAllPorts"] == false
                && host["PortBindings"] == json!({})
                // Docker's HostConfig omits both empty collections. The
                // top-level Mounts list alone only describes resolved mounts.
                && host.get("Tmpfs").is_none_or(|value| value == &json!({}))
                && host.get("Mounts").is_none_or(|value| value == &json!([]))
                && row["Mounts"] == json!([])
                && standalone(&row["Config"]["Labels"])
                && row["Config"]["Healthcheck"].is_null()
                && row["Config"]["OpenStdin"] == false
                && row["Config"]["Tty"] == false,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject() -> Subject {
        Subject {
            uid: 1000,
            gid: 1000,
            pid: 123,
            socket: [3, 5],
            instance: "local".into(),
            target: "a".repeat(64),
            container: "b".repeat(64),
            image_id: "c".repeat(64),
            network: "private".into(),
            home: "/home/managed".into(),
            slice: "test.slice".into(),
        }
    }

    #[test]
    fn only_a_direct_managed_runtime_is_eligible() {
        let subject = subject();
        let features = json!({"ociVersionMin":"1.0.0","ociVersionMax":"1.0.2"}).to_string();
        let status = json!({FEATURES:features});
        let mut info = json!({
            "Runtimes":{RUNTIME:{"path":WRAPPER,"status":status}}, "SecurityOptions":["name=rootless"],
            "DockerRootDir":"/home/managed/.local/share/docker", "CgroupDriver":"systemd","CgroupVersion":"2"
        });
        subject.runtime(&info).unwrap();
        info["Runtimes"][RUNTIME] = json!({"path":WRAPPER});
        subject.runtime(&info).unwrap();
        for other in [
            json!({"path":"/usr/lib/palladium/palladium-rootless","status":status}),
            json!({"path":WRAPPER,"status":status,"runtimeArgs":["extra"]}),
            json!({"path":WRAPPER,"status":status,"runtimeType":"other"}),
            json!({"path":WRAPPER,"status":status,"options":{}}),
            json!({"path":WRAPPER,"runtimeArgs":["extra"]}),
            json!({"path":WRAPPER,"status":null}),
            json!({"path":WRAPPER,"status":{FEATURES:features,"extra":"x"}}),
            json!({"path":WRAPPER,"status":{FEATURES:{"ociVersionMin":"1.0.0"}}}),
            json!({"path":WRAPPER,"status":{FEATURES:"[]"}}),
            json!({"path":WRAPPER,"status":{FEATURES:"garbage"}}),
            json!({"path":WRAPPER,"status":{FEATURES:format!("{features}{}", " ".repeat(MAX_FEATURES))}}),
            Value::Null,
        ] {
            info["Runtimes"][RUNTIME] = other;
            assert!(subject.runtime(&info).is_err());
        }
    }

    fn profile(subject: &Subject) -> Value {
        json!({
            "Image":format!("sha256:{}",subject.image_id), "Mounts":[],
            "NetworkSettings":{"Networks":{"private":{}}},
            "Config":{"OpenStdin":false, "Tty":false},
            "State":{"Status":"created","StartedAt":"0001-01-01T00:00:00Z","Pid":0,"Running":false,"Paused":false,"Dead":false,"Restarting":false},
            "HostConfig":{"Runtime":RUNTIME,"CgroupParent":"test.slice","NetworkMode":"private","RestartPolicy":{"Name":"no"},
                "AutoRemove":false,"IpcMode":"private","CgroupnsMode":"private","PidMode":"","UTSMode":"",
                "Privileged":false,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"],"PublishAllPorts":false,
                "PortBindings":{},"CapAdd":null,"Binds":null,"Devices":[],"DeviceRequests":[],"DeviceCgroupRules":null,"VolumesFrom":null}
        })
    }

    #[test]
    fn reject_partial_one_off_and_podman_compose_even_without_a_slot() {
        let subject = subject();
        let mut row = profile(&subject);
        for labels in [Value::Null, json!({}), json!({"org.example.owner":"local"})] {
            row["Config"]["Labels"] = labels;
            subject.profile(&row).unwrap();
        }
        for labels in [
            json!({"com.docker.compose.oneoff":"True"}),
            json!({"com.docker.compose.project":""}),
            json!({"com.docker.compose.container-number":"not-a-number"}),
            json!({"io.podman.compose.version":"1"}),
            json!({"io.podman.compose.project":null}),
            json!([]),
        ] {
            let listed: Listed =
                serde_json::from_value(json!({"Id":subject.container,"Labels":labels})).unwrap();
            assert!(!standalone(&listed.labels));
            row["Config"]["Labels"] = labels;
            assert!(subject.profile(&row).is_err());
        }
    }

    #[test]
    fn configured_mounts_must_be_omitted_or_empty_in_their_own_shape() {
        let subject = subject();
        let mut row = profile(&subject);
        subject.profile(&row).unwrap();
        row["HostConfig"]["Tmpfs"] = json!({});
        row["HostConfig"]["Mounts"] = json!([]);
        subject.profile(&row).unwrap();
        for (key, value) in [
            ("Tmpfs", json!({"/tmp":"rw"})),
            ("Tmpfs", json!([])),
            ("Tmpfs", Value::Null),
            ("Mounts", json!([{"Type":"tmpfs","Target":"/tmp"}])),
            ("Mounts", json!({})),
            ("Mounts", Value::Null),
        ] {
            let mut changed = row.clone();
            changed["HostConfig"][key] = value;
            assert!(subject.profile(&changed).is_err());
        }
    }

    #[test]
    fn require_a_never_started_isolated_subject_in_the_selected_slice() {
        let subject = subject();
        let row = profile(&subject);
        subject.profile(&row).unwrap();
        for (path, value) in [
            ("/State/Pid", json!(1)),
            ("/State/Status", json!("exited")),
            ("/State/StartedAt", json!("prior")),
            ("/HostConfig/Runtime", json!("palladium")),
            ("/HostConfig/CgroupParent", json!("other.slice")),
            ("/HostConfig/NetworkMode", json!("host")),
            ("/HostConfig/RestartPolicy/Name", json!("always")),
            ("/HostConfig/PublishAllPorts", json!(true)),
            ("/HostConfig/PortBindings", Value::Null),
            ("/HostConfig/CapAdd", json!(["NET_ADMIN"])),
            ("/HostConfig/SecurityOpt", json!([])),
            ("/Image", json!("other")),
            ("/Mounts", json!([{}])),
        ] {
            let mut changed = row.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(subject.profile(&changed).is_err(), "{path}");
        }
    }
}
