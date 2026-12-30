//! A v2 digest is returned on the private input socket only. The caller
//! validates the approved CIDRs. Here both engine pools must match verbatim.
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use rustix::fs::OFlags;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::inventory::config::{full_id, open};
use crate::inventory::digest;
use crate::inventory::runtime::inhibited_docker::{RUNTIME, Subject, require};

const CONTROLLER: &str = "/usr/lib/palladium/palladium-rootless";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    version: u8,
    controller: i32,
    ipam: Approval,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    ipv4_subnet: String,
    ipv4_gateway: String,
    ipv6_subnet: String,
    ipv6_gateway: String,
}

#[derive(Deserialize)]
struct Bridge {
    #[serde(rename = "IPAM")]
    ipam: Ipam,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Ipam {
    driver: String,
    options: BTreeMap<String, String>,
    config: [Pool; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Pool {
    subnet: String,
    gateway: String,
}

impl Snapshot {
    pub(super) fn present<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Self>, D::Error> {
        Self::deserialize(input).map(Some)
    }

    pub(super) fn channel(&self, input: BorrowedFd<'_>) -> io::Result<UnixStream> {
        require(self.version == 2 && self.controller > 1)?;
        let socket = UnixStream::from(input.try_clone_to_owned()?);
        require(socket.local_addr()?.is_unnamed() && socket.peer_addr()?.is_unnamed())?;
        socket.set_nonblocking(true)?;
        let socket = tokio::net::UnixStream::from_std(socket)?;
        // SO_PEERCRED on the inherited pair identifies the creator, not timeout.
        let peer = socket.peer_cred()?;
        require(peer.uid() == 0 && peer.pid() == Some(self.controller))?;
        let running = fs::metadata(format!("/proc/{}/exe", self.controller))?;
        let installed = open(Path::new(CONTROLLER), OFlags::PATH)?.metadata()?;
        require(
            installed.is_file()
                && installed.uid() == 0
                && installed.mode() & 0o022 == 0
                && (running.dev(), running.ino()) == (installed.dev(), installed.ino()),
        )?;
        socket.into_std()
    }

    pub(super) fn bridge(&self, bytes: &[u8]) -> io::Result<Value> {
        // Decode the original response so duplicate IPAM fields cannot be
        // collapsed by a JSON map. No absent or synthesized gateway is valid.
        let ipam = serde_json::from_slice::<Bridge>(bytes)?.ipam;
        let [ipv4, ipv6] = ipam.config;
        require(
            ipam.driver == "default"
                && ipam.options.is_empty()
                && ipv4.subnet == self.ipam.ipv4_subnet
                && ipv4.gateway == self.ipam.ipv4_gateway
                && ipv6.subnet == self.ipam.ipv6_subnet
                && ipv6.gateway == self.ipam.ipv6_gateway,
        )?;
        let bridge: Value = serde_json::from_slice(bytes)?;
        require(
            bridge.is_object()
                && bridge["IPAM"].is_object()
                && bridge["IPAM"]["Config"]
                    .as_array()
                    .is_some_and(|pools| pools.iter().all(Value::is_object)),
        )?;
        Ok(bridge)
    }
}

fn present(value: &Value) -> bool {
    value.as_str().is_some_and(|text| !text.is_empty())
}

impl Subject {
    pub(super) fn snapshot(&self, info: &Value, bridge: &Value, row: &Value) -> io::Result<String> {
        let endpoint = &row["NetworkSettings"]["Networks"][&self.network];
        let network = &bridge["Id"];
        require(
            network.as_str().is_some_and(full_id)
                && endpoint.is_object()
                && (endpoint["NetworkID"] == "" || endpoint["NetworkID"] == *network)
                && ["ID", "ServerVersion", "Driver"]
                    .iter()
                    .all(|key| present(&info[key]))
                && present(&row["Created"])
                && present(&row["Path"])
                && row["Args"]
                    .as_array()
                    .is_some_and(|args| args.iter().all(Value::is_string)),
        )?;
        // Deliberately omit daemon uptime, peer IDs and counters. Keep the
        // entire verified bridge and selected configurations, including array order.
        digest(&(
            "palladium:inhibited-docker:v2",
            (
                &info["ID"],
                &info["ServerVersion"],
                &info["DockerRootDir"],
                &info["Driver"],
                &info["CgroupDriver"],
                &info["CgroupVersion"],
                &info["Runtimes"][RUNTIME],
            ),
            bridge,
            (
                &row["Id"],
                &row["Image"],
                &row["Name"],
                &row["Created"],
                &row["Path"],
                &row["Args"],
                &row["Config"],
                &row["HostConfig"],
                endpoint,
            ),
        ))
    }
}
