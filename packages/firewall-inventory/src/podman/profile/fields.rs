use std::io;

use serde_json::{Value, json};

use crate::podman::profile::{MANAGED, Setup, Subject, require};
use crate::podman::{VERSION, verify_native_row};

const LABEL: &str = "org.palladium.fixture.inventory";
const ZERO_START: &str = "0001-01-01T00:00:00Z";

impl Setup {
    pub(super) fn graph_root(&self) -> String {
        format!("{}/.local/share/containers/storage", self.home)
    }

    pub(super) fn run_root(&self) -> String {
        format!("/run/user/{}/containers", self.uid)
    }
}

pub(super) fn info(subject: &Setup, bytes: &[u8], containers: u8) -> io::Result<Vec<String>> {
    let report: Value = serde_json::from_slice(bytes)?;
    let version = &report["version"];
    let host = &report["host"];
    let store = &report["store"];
    // The managed wrapper declines --version. Native info still reports the
    // engine version independently, with both optional runtime fields null.
    require(
        version["Version"] == VERSION
            && version["APIVersion"] == VERSION
            && version["Os"] == "linux"
            && version["OsArch"] == "linux/amd64"
            && host["os"] == "linux"
            && host["arch"] == "amd64"
            && host["security"]["rootless"] == true
            && host["cgroupManager"] == "systemd"
            && host["cgroupVersion"] == "v2"
            && host.get("ociRuntime") == Some(&Value::Null)
            && host.get("conmon") == Some(&Value::Null)
            && store["graphRoot"] == subject.graph_root()
            && store["runRoot"] == subject.run_root()
            && store["imageStore"]["number"] == 1
            && store["containerStore"]["number"] == containers,
    )?;
    let raw = host["security"]["capabilities"]
        .as_str()
        .ok_or(io::ErrorKind::InvalidData)?;
    require(raw.len() <= 1024 && raw.split(',').count() == 11)?;
    let mut defaults: Vec<_> = raw.split(',').map(str::to_owned).collect();
    defaults.sort_unstable();
    defaults.dedup();
    require(
        defaults.len() == 11
            && defaults.iter().all(|cap| {
                cap.strip_prefix("CAP_").is_some_and(|name| {
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
                })
            }),
    )?;
    Ok(defaults)
}

fn image(row: &Value, id: &str) -> bool {
    row.as_str()
        .is_some_and(|image| image.strip_prefix("sha256:").unwrap_or(image) == id)
}

pub(super) fn list(subject: &Subject, bytes: &[u8]) -> io::Result<()> {
    verify_native_row(&subject.container, bytes)?;
    let [row]: [Value; 1] = serde_json::from_slice(bytes)?;
    require(
        row["Names"] == json!([subject.name])
            && image(&row["ImageID"], &subject.image_id)
            && row["Labels"] == json!({LABEL:subject.token}),
    )
}

pub(super) fn inspect(
    subject: &Subject,
    defaults: &[String],
    command: &[&str],
    network_mode: &str,
    bytes: &[u8],
) -> io::Result<()> {
    let row: Value = serde_json::from_slice(bytes)?;
    let state = &row["State"];
    let config = &row["Config"];
    let host = &row["HostConfig"];
    // Podman 5.4.2 keeps the full command in Cmd. Its multi-token Args
    // projection omits Path, while the baseline single-token fixture echoes it.
    let [path, args @ ..] = command else {
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    let projected_args = if args.is_empty() { command } else { args };
    require(
        row["Id"] == subject.container
            && image(&row["Image"], &subject.image_id)
            && row["Name"] == subject.name
            && row["OCIRuntime"] == MANAGED
            && row["Pod"] == ""
            && row["IsInfra"] == false
            && row["RestartCount"] == 0
            && state["Status"] == "created"
            && state["Pid"] == 0
            && state["StartedAt"] == ZERO_START
            && state.get("ConmonPid").is_none()
            && ["Running", "Paused", "Dead", "Restarting"]
                .iter()
                .all(|key| state[key] == false),
    )?;
    require(
        config["Labels"] == json!({LABEL:subject.token})
            && ["CreateCommand", "StartupHealthCheck", "Healthcheck"]
                .iter()
                .all(|key| config.get(key).is_none())
            && row["Path"] == *path
            && row["Args"] == json!(projected_args)
            && config["Cmd"] == json!(command)
            && config.get("Entrypoint") == Some(&Value::Null)
            && (row.get("Mounts") == Some(&Value::Null) || row["Mounts"] == json!([])),
    )?;
    // The legacy Cgroups projection does not prove the request's cgroups_mode.
    require(
        host["CgroupParent"] == subject.slice
            && host["CgroupManager"] == "systemd"
            && host["Cgroups"] == "default"
            && host.get("CgroupsMode").is_none()
            && ["CgroupMode", "PidMode", "IpcMode", "UTSMode"]
                .iter()
                .all(|key| host[key] == "private")
            && host["NetworkMode"] == network_mode
            && host["PortBindings"] == json!({})
            && host["PublishAllPorts"] == false
            && host["AutoRemove"] == false
            && host["RestartPolicy"]["Name"] == "no"
            && host["Privileged"] == false
            && (host["SecurityOpt"] == json!(["no-new-privileges"])
                || host["SecurityOpt"] == json!(["no-new-privileges:true"]))
            && host["CapDrop"] == json!(defaults)
            && host["CapAdd"] == json!([])
            && row.get("BoundingCaps") == Some(&Value::Null)
            && row.get("EffectiveCaps") == Some(&Value::Null),
    )
}
