//! Private stopped check for the local inhibited-enrollment command.
//! The caller holds the daemon pidfd and socket across this entire observation.
mod snapshot;
use crate::inventory::Reconcile;

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::path::Path;

use rustix::process::{geteuid, getuid};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::inventory::config::{Config, Runtime, full_id, identifier};
use crate::inventory::endpoint::Endpoint;
use crate::inventory::runtime::inhibited_docker::snapshot::Snapshot;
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
    #[serde(default, deserialize_with = "Snapshot::present")]
    snapshot: Option<Snapshot>,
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
    let subject = Subject::parse(&bytes)?;
    tokio::time::timeout(SNAPSHOT_LIMIT, subject.verify())
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

impl Subject {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let subject: Self = serde_json::from_slice(bytes)?;
        if subject.snapshot.is_some() {
            let value: Value = serde_json::from_slice(bytes)?;
            require(
                value.is_object()
                    && value["snapshot"].is_object()
                    && value["snapshot"]["ipam"].is_object(),
            )?;
        }
        Ok(subject)
    }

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
        let reply = self
            .snapshot
            .as_ref()
            .map(|request| request.channel(io::stdin().as_fd()))
            .transpose()?;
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
        let info: Value =
            serde_json::from_slice(&self.get(&endpoint, "/info", MAX_INSPECT_BYTES).await?)?;
        self.runtime(&info)?;
        let network = format!("/networks/{}", self.network);
        let bytes = self.get(&endpoint, &network, MAX_INSPECT_BYTES).await?;
        let bridge: Value = match &self.snapshot {
            Some(snapshot) => snapshot.bridge(&bytes)?,
            None => serde_json::from_slice(&bytes)?,
        };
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
        let row: Value = serde_json::from_slice(&bytes)?;
        self.profile(&row)?;
        require(
            instance.same_configuration(&configured()?)
                && Endpoint::pin(&instance)?.identity_for(scope)? == socket,
        )?;
        if let Some(mut channel) = reply {
            channel.write_all(self.snapshot(&info, &bridge, &row)?.as_bytes())?;
        }
        Ok(())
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

    fn snapshot_request() -> Snapshot {
        serde_json::from_str(include_str!("../../../tests/fixtures/docker-snapshot.json")).unwrap()
    }

    fn pools() -> Value {
        json!({"IPAM":{"Driver":"default","Options":{},"Config":[
            {"Subnet":"192.0.2.128/25","Gateway":"192.0.2.161"},
            {"Subnet":"2001:db8:40::/56","Gateway":"2001:db8:40::8"}
        ]}})
    }

    #[test]
    fn private_snapshot_rejects_positional_structs_and_duplicates() {
        let snapshot: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/docker-snapshot.json"))
                .unwrap();
        let ipam = &snapshot["ipam"];
        let mut subject = json!({
            "uid":1000, "gid":1000, "pid":321, "socket":[3,4], "instance":"local",
            "target":"a".repeat(64), "container":"b".repeat(64), "image_id":"c".repeat(64),
            "network":"private", "home":"/home/managed","slice":"dedicated.slice"
        });
        let accepted = |value: &Value| Subject::parse(&serde_json::to_vec(value).unwrap()).is_ok();
        assert!(accepted(&subject));
        let mut positional = json!([
            1000,
            1000,
            321,
            [3, 4],
            "local",
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "private",
            "/home/managed",
            "dedicated.slice"
        ]);
        assert!(accepted(&positional));
        positional.as_array_mut().unwrap().push(snapshot.clone());
        assert!(!accepted(&positional));
        subject["snapshot"] = snapshot.clone();
        assert!(accepted(&subject));
        let duplicate = subject.to_string().replace(
            r#""controller":123"#,
            r#""controller":123,"controller":123"#,
        );
        assert!(Subject::parse(duplicate.as_bytes()).is_err());
        subject["snapshot"] = json!([2, 123, ipam]);
        assert!(!accepted(&subject));
        subject["snapshot"] = snapshot.clone();
        subject["snapshot"]["ipam"] = json!([
            ipam["ipv4_subnet"],
            ipam["ipv4_gateway"],
            ipam["ipv6_subnet"],
            ipam["ipv6_gateway"]
        ]);
        assert!(!accepted(&subject));
    }

    #[test]
    fn only_a_private_root_controller_can_receive_a_digest() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let (pair, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(snapshot_request().channel(pair.as_fd()).is_err());
        let ordinary = std::fs::File::open("/dev/null").unwrap();
        assert!(snapshot_request().channel(ordinary.as_fd()).is_err());
    }

    #[test]
    fn exact_ipam_values_and_shape_are_required() {
        let request = snapshot_request();
        let accepted = |value: &Value| request.bridge(&serde_json::to_vec(value).unwrap()).is_ok();
        assert!(accepted(&pools()));
        assert!(!accepted(&json!([pools()["IPAM"]])));
        for (path, value) in [
            ("/IPAM", json!(["default", {}, pools()["IPAM"]["Config"]])),
            ("/IPAM/Config/0", json!(["192.0.2.128/25", "192.0.2.161"])),
            (
                "/IPAM/Config/1",
                json!(["2001:db8:40::/56", "2001:db8:40::8"]),
            ),
            ("/IPAM/Driver", json!("other")),
            ("/IPAM/Options", Value::Null),
            ("/IPAM/Options", json!({"flag":"yes"})),
            ("/IPAM/Config/0/Gateway", json!("192.0.2.162")),
            ("/IPAM/Config/1/Subnet", json!("2001:db8:40::/64")),
            ("/IPAM/Config/1/Gateway", Value::Null),
            ("/IPAM/Config", json!([])),
        ] {
            let mut changed = pools();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(!accepted(&changed), "{path}");
        }
        let mut changed = pools();
        changed["IPAM"]["Config"][0]
            .as_object_mut()
            .unwrap()
            .remove("Gateway");
        assert!(!accepted(&changed));
        let mut changed = pools();
        changed["IPAM"]["Config"][0]["IPRange"] = json!("");
        assert!(!accepted(&changed));
        let mut changed = pools();
        changed["IPAM"]["Extra"] = Value::Null;
        assert!(!accepted(&changed));
        let mut changed = pools();
        changed["IPAM"]["Config"].as_array_mut().unwrap().reverse();
        assert!(!accepted(&changed));
        let duplicate = pools()
            .to_string()
            .replace(r#""Options":{}"#, r#""Options":{},"Options":{}"#);
        assert!(request.bridge(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn digest_binds_settings_and_selected_subject_without_returning_values() {
        let subject = subject();
        let mut row = profile(&subject);
        row["Id"] = json!(subject.container);
        row["Name"] = json!("/managed");
        row["Created"] = json!("2026-01-02T03:04:05Z");
        row["Args"] = json!(["private-argument"]);
        row["Path"] = json!("/bin/true");
        row["Config"]["Env"] = json!(["PRIVATE=private-value"]);
        row["NetworkSettings"]["Networks"]["private"]["NetworkID"] = json!("");
        let mut bridge = pools();
        bridge["Id"] = json!("d".repeat(64));
        let mut info = json!({"ID":"dedicated","ServerVersion":"26.1.5","Driver":"overlay2",
            "CgroupDriver":"systemd","CgroupVersion":"2","DockerRootDir":"/home/managed/.local/share/docker",
            "Runtimes":{RUNTIME:{"path":WRAPPER}}});
        let digest = subject.snapshot(&info, &bridge, &row).unwrap();
        assert!(full_id(&digest));
        info["SystemTime"] = json!("later");
        assert_eq!(digest, subject.snapshot(&info, &bridge, &row).unwrap());
        for path in [
            "/ID",
            "/ServerVersion",
            "/Driver",
            "/Runtimes/palladium-managed/path",
        ] {
            let mut changed = info.clone();
            *changed.pointer_mut(path).unwrap() = json!("different");
            assert_ne!(digest, subject.snapshot(&changed, &bridge, &row).unwrap());
        }
        for path in [
            "/Created",
            "/Config/Env/0",
            "/Path",
            "/Args/0",
            "/HostConfig/Runtime",
            "/Image",
            "/Name",
        ] {
            let mut changed = row.clone();
            *changed.pointer_mut(path).unwrap() = json!("different");
            assert_ne!(digest, subject.snapshot(&info, &bridge, &changed).unwrap());
        }
        bridge["Id"] = json!("e".repeat(64));
        assert_ne!(digest, subject.snapshot(&info, &bridge, &row).unwrap());
        row["NetworkSettings"]["Networks"]["private"]["NetworkID"] = json!("d".repeat(64));
        assert!(subject.snapshot(&info, &bridge, &row).is_err());
    }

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
            snapshot: None,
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
