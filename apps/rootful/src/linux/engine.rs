use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::process::Stdio;

use rustix::fs::OFlags;
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with,
    sockopt::socket_peercred,
};
use serde_json::{Value, json};

use crate::linux::{Engine, Error, Plan, runtime, store};

pub(crate) struct Endpoint {
    _file: File,
    engine: Engine,
    path: String,
    identity: [u64; 2],
}

impl Endpoint {
    pub(crate) fn identity(&self) -> [u64; 2] {
        self.identity
    }

    pub(crate) fn inspect(&self, args: &[&str]) -> Result<Value, Error> {
        let url = format!("unix://{}", self.path);
        let (program, mut options) = match self.engine {
            Engine::Docker => ("/usr/bin/docker", vec!["--host", &url]),
            Engine::Podman => ("/usr/bin/podman", vec!["--remote", "--url", &url]),
        };
        options.extend_from_slice(args);
        runtime::inspect(program, &options)
    }

    pub(crate) fn start(&self, id: &str) -> Result<(), Error> {
        if self.engine != Engine::Docker {
            return Err(Error::Engine);
        }
        self.recheck()?;
        let status = runtime::command("/usr/bin/timeout")
            .args(["--kill-after=1", "120", "/usr/bin/docker", "--host"])
            .arg(format!("unix://{}", self.path))
            .args(["start", "--", id])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(Error::Runtime);
        }
        self.recheck()
    }

    pub(crate) fn recheck(&self) -> Result<(), Error> {
        if self.engine.endpoint()?.identity() != self.identity() {
            return Err(Error::Engine);
        }
        Ok(())
    }
}

impl Engine {
    pub(crate) fn endpoint(self) -> Result<Endpoint, Error> {
        let name = match self {
            Self::Docker => "/run/docker.sock",
            Self::Podman => "/run/podman/podman.sock",
        };
        let file = store::open(name, OFlags::PATH)?;
        let meta = file.metadata()?;
        if meta.uid() != 0
            || !meta.file_type().is_socket()
            || meta.nlink() != 1
            || meta.mode() & 0o002 != 0
        {
            return Err(Error::Engine);
        }
        let path = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
        let socket = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .map_err(io::Error::from)?;
        let address = SocketAddrUnix::new(path.as_str()).map_err(io::Error::from)?;
        connect(&socket, &address).map_err(io::Error::from)?;
        if !socket_peercred(&socket)
            .map_err(io::Error::from)?
            .uid
            .is_root()
        {
            return Err(Error::Engine);
        }
        Ok(Endpoint {
            _file: file,
            engine: self,
            path,
            identity: [meta.dev(), meta.ino()],
        })
    }
}

fn empty(field: &Value) -> bool {
    field.is_null() || field.as_array().is_some_and(Vec::is_empty)
}

fn port(value: &str) -> bool {
    !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u16>().is_ok()
}

fn host_binding(value: &Value) -> bool {
    value.as_object().is_some_and(|fields| fields.len() == 2)
        && value["HostIp"]
            .as_str()
            .is_some_and(|ip| ip.is_empty() || ip.parse::<IpAddr>().is_ok())
        && value["HostPort"]
            .as_str()
            .is_some_and(|n| n.is_empty() || port(n))
}

fn check_ports(host: &Value) -> Result<(), Error> {
    let bindings = host["PortBindings"].as_object().ok_or(Error::Isolation)?;
    // Only classify known publication shapes. Any other nonempty map still fails.
    for (key, values) in bindings {
        if !key
            .split_once('/')
            .is_some_and(|(n, protocol)| port(n) && matches!(protocol, "tcp" | "udp" | "sctp"))
            || !values
                .as_array()
                .is_some_and(|rows| !rows.is_empty() && rows.iter().all(host_binding))
        {
            return Err(Error::Isolation);
        }
    }
    // Docker can assign ports at start even when the stopped mapping is empty.
    let automatic = host["PublishAllPorts"].as_bool().ok_or(Error::Isolation)?;
    if bindings.is_empty() && !automatic {
        return Ok(());
    }
    Err(Error::PublishedPorts)
}

impl Plan {
    pub(crate) fn inspect(&self) -> Result<[u64; 2], Error> {
        let socket = self.engine.endpoint()?;
        self.inspect_at(&socket)?;
        socket.recheck()?;
        Ok(socket.identity())
    }

    pub(crate) fn record(&self, socket: &Endpoint) -> Result<Value, Error> {
        let Value::Array(records) =
            socket.inspect(&["inspect", "--type=container", &self.container_id])?
        else {
            return Err(Error::Engine);
        };
        let [record]: [Value; 1] = records.try_into().map_err(|_| Error::Engine)?;
        if record["Id"] != self.container_id {
            return Err(Error::Engine);
        }
        Ok(record)
    }

    pub(crate) fn inspect_at(&self, socket: &Endpoint) -> Result<Value, Error> {
        let record = self.record(socket)?;
        self.check_container(&record)?;
        Ok(record)
    }

    pub(crate) fn check_container(&self, record: &Value) -> Result<(), Error> {
        let host = &record["HostConfig"];
        let state = &record["State"];
        let config = &record["Config"];
        let image = record["Image"].as_str().ok_or(Error::Engine)?;
        if record["Id"] != self.container_id
            || image.strip_prefix("sha256:").unwrap_or(image) != self.image_id
            || host["CgroupParent"] != self.slice()
            || state["Running"] != false
            || state["Pid"] != 0
            || state["Restarting"] != false
            || state["Paused"] != false
            || state["Dead"] != false
            || !matches!(
                state["Status"].as_str(),
                Some("created" | "exited" | "configured" | "stopped")
            )
            || !record["NetworkSettings"]["Networks"]
                .as_object()
                .is_some_and(|networks| networks.len() == 1 && networks.contains_key(&self.network))
            || matches!(self.network.as_str(), "host" | "none" | "")
        {
            return Err(Error::Engine);
        }
        let dedicated = match self.engine {
            Engine::Docker => {
                host["Runtime"] == "palladium"
                    && host["NetworkMode"] == self.network
                    && host["CgroupnsMode"] == "private"
                    && host["PidMode"] == ""
                    && host["UTSMode"] == ""
                    && host["CapDrop"] == json!(["ALL"])
            }
            Engine::Podman => {
                record["OCIRuntime"] == runtime::ADAPTER_RUNTIME
                    && host["NetworkMode"] == "bridge"
                    && host["CgroupMode"] == "private"
                    && host["CgroupManager"] == "systemd"
                    && host["PidMode"] == "private"
                    && host["UTSMode"] == "private"
                    && empty(&record["EffectiveCaps"])
                    && empty(&record["BoundingCaps"])
            }
        };
        if !dedicated
            || host["RestartPolicy"]["Name"] != "no"
            || host["Privileged"] != false
            || host["SecurityOpt"] != json!(["no-new-privileges"])
            || host["IpcMode"] != "private"
            || host["AutoRemove"] != false
            || config["OpenStdin"] != false
            || config["Tty"] != false
            || !config["Healthcheck"].is_null()
            || record["Mounts"] != json!([])
            || [
                "CapAdd",
                "Binds",
                "Devices",
                "DeviceRequests",
                "DeviceCgroupRules",
                "VolumesFrom",
            ]
            .iter()
            .any(|key| !empty(&host[key]))
        {
            return Err(Error::Isolation);
        }
        check_ports(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::fixture;

    fn stopped(plan: &Plan) -> Value {
        let mut record = json!({
            "Id":plan.container_id,
            "Image":format!("sha256:{}",plan.image_id),
            "Mounts":[],
            "State":{"Running":false,"Restarting":false,"Paused":false,"Dead":false,"Pid":0,"Status":"created"},
            "Config":{"OpenStdin":false,"Tty":false},
            "NetworkSettings":{"Networks":{plan.network.clone():{}}},
            "HostConfig":{
                "CgroupParent":plan.slice(),"Runtime":"palladium","PortBindings":{},"PublishAllPorts":false,
                "NetworkMode":plan.network,"CgroupnsMode":"private","PidMode":"","UTSMode":"",
                "CapDrop":["ALL"],"Privileged":false,"SecurityOpt":["no-new-privileges"],
                "IpcMode":"private","RestartPolicy":{"Name":"no"},"AutoRemove":false
            }
        });
        if plan.engine == Engine::Podman {
            let host = &mut record["HostConfig"];
            host["CgroupMode"] = json!("private");
            host["CgroupManager"] = json!("systemd");
            host["NetworkMode"] = json!("bridge");
            host["PidMode"] = json!("private");
            host["UTSMode"] = json!("private");
            record["OCIRuntime"] = json!(runtime::ADAPTER_RUNTIME);
        }
        record
    }

    #[test]
    fn refuses_unsafe_or_changed_container() {
        let plan = fixture(Engine::Docker);
        let record = stopped(&plan);
        plan.check_container(&record).unwrap();
        for (field, other) in [
            ("Runtime", json!("runc")),
            ("NetworkMode", json!("host")),
            ("Privileged", json!(true)),
            ("CapDrop", json!([])),
            ("CapAdd", json!(["NET_RAW"])),
            ("SecurityOpt", json!([])),
            ("RestartPolicy", json!({"Name":"always"})),
            ("CgroupParent", json!("system.slice")),
            ("Devices", json!([{}])),
            ("Binds", json!(["/run/docker.sock:/tmp/runtime"])),
            ("PortBindings", json!({"80/tcp":[]})),
        ] {
            let mut changed = record.clone();
            changed["HostConfig"][field] = other;
            assert!(plan.check_container(&changed).is_err());
        }
        for (field, value) in [
            ("Image", json!("other")),
            ("Id", json!("other")),
            ("Mounts", json!([{}])),
            ("State", json!({"Running":true})),
        ] {
            let mut changed = record.clone();
            changed[field] = value;
            assert!(plan.check_container(&changed).is_err());
        }
    }

    #[test]
    fn requires_dedicated_podman_runtime() {
        let plan = fixture(Engine::Podman);
        let mut record = stopped(&plan);
        plan.check_container(&record).unwrap();
        record["OCIRuntime"] = json!("/usr/bin/crun");
        assert!(plan.check_container(&record).is_err());
    }

    #[test]
    fn publication_refusal_needs_an_otherwise_matching_subject() {
        for engine in [Engine::Docker, Engine::Podman] {
            let plan = fixture(engine);
            let mut record = stopped(&plan);
            record["Config"]["ExposedPorts"] = json!({"8080/tcp":{}});
            plan.check_container(&record).unwrap();
            for bindings in [
                json!({"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"39101"}]}),
                json!({"8080/udp":[{"HostIp":"","HostPort":"39102"}]}),
                json!({"8080/tcp":[{"HostIp":"","HostPort":""}]}),
                json!({"8080/tcp":[{"HostIp":"::1","HostPort":"1"},{"HostIp":"::","HostPort":"65535"}]}),
            ] {
                record["HostConfig"]["PortBindings"] = bindings;
                assert!(matches!(
                    plan.check_container(&record),
                    Err(Error::PublishedPorts)
                ));
            }
            record["HostConfig"]["Privileged"] = json!(true);
            assert!(matches!(
                plan.check_container(&record),
                Err(Error::Isolation)
            ));
            record["Id"] = json!("other");
            assert!(matches!(plan.check_container(&record), Err(Error::Engine)));
        }
    }

    #[test]
    fn automatic_publication_is_refused_even_with_an_empty_binding_map() {
        for engine in [Engine::Docker, Engine::Podman] {
            let plan = fixture(engine);
            let mut record = stopped(&plan);
            record["Config"]["ExposedPorts"] = json!({"8080/tcp":{}});
            plan.check_container(&record).unwrap();
            record["HostConfig"]
                .as_object_mut()
                .unwrap()
                .remove("PublishAllPorts");
            assert!(matches!(
                plan.check_container(&record),
                Err(Error::Isolation)
            ));
            for value in [Value::Null, json!("false"), json!(0)] {
                record["HostConfig"]["PublishAllPorts"] = value;
                assert!(matches!(
                    plan.check_container(&record),
                    Err(Error::Isolation)
                ));
            }
            record["HostConfig"]["PublishAllPorts"] = json!(true);
            assert!(matches!(
                plan.check_container(&record),
                Err(Error::PublishedPorts)
            ));
            record["Config"]
                .as_object_mut()
                .unwrap()
                .remove("ExposedPorts");
            assert!(matches!(
                plan.check_container(&record),
                Err(Error::PublishedPorts)
            ));
            record["HostConfig"]["PortBindings"] = json!({"8080/tcp": null});
            assert!(matches!(
                plan.check_container(&record),
                Err(Error::Isolation)
            ));
        }
    }

    #[test]
    fn malformed_bindings_remain_generic_isolation_failures() {
        let plan = fixture(Engine::Docker);
        let mut record = stopped(&plan);
        record["HostConfig"]
            .as_object_mut()
            .unwrap()
            .remove("PortBindings");
        assert!(matches!(
            plan.check_container(&record),
            Err(Error::Isolation)
        ));
        for bindings in [
            Value::Null,
            json!([]),
            json!({"80/tcp": null}),
            json!({"80/tcp":[]}),
            json!({"80/tcp":[{}]}),
            json!({"80/tcp":[{"HostIp":"","HostPort":80}]}),
            json!({"80/tcp":[{"HostIp":"invalid","HostPort":"8080"}]}),
            json!({"80/tcp":[{"HostIp":"","HostPort":"65536"}]}),
            json!({"80/tcp":[{"HostIp":"","HostPort":"80","extra":0}]}),
            json!({"0/tcp":[{"HostIp":"","HostPort":"80"}]}),
            json!({"80/other":[{"HostIp":"","HostPort":"80"}]}),
            json!({"80/tcp":[{"HostIp":"","HostPort":"80"}],"81/tcp":[]}),
        ] {
            record["HostConfig"]["PortBindings"] = bindings;
            assert!(matches!(
                plan.check_container(&record),
                Err(Error::Isolation)
            ));
        }
    }
}
