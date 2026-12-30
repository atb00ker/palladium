//! An operator diagnostic for one pinned Podman 5.4.2 service.

mod listener;
#[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
pub(in crate::inventory) mod profile;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::path::Path;
use std::{fmt, fs, io};

use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer};

use crate::inventory::config::{Config, Instance, Runtime, full_id, identifier};
use crate::inventory::endpoint::Endpoint;
use crate::inventory::runtime::podman_stopped::listener::Listener;
use crate::inventory::runtime::{MAX_LIST_BYTES, MAX_VERSION_BYTES};
use crate::inventory::{CONFIG, Scope, StoppedBinding};

const VERSION: &str = "5.4.2";
const NATIVE_LIST: &str =
    "/v5.4.2/libpod/containers/json?all=true&namespace=false&size=false&sync=true";

pub(crate) struct PodmanStopped<'a> {
    pub binding: StoppedBinding<'a>,
    pub gid: u32,
    pub pid: i32,
}

fn host_root() -> io::Result<()> {
    use rustix::process::{geteuid, getuid};

    if !getuid().is_root()
        || !geteuid().is_root()
        || !fs::read_to_string("/proc/self/uid_map")?
            .split_whitespace()
            .eq(["0", "0", "4294967295"])
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

impl PodmanStopped<'_> {
    pub(crate) async fn diagnose(&self) -> io::Result<()> {
        host_root()?;
        let binding = &self.binding;
        let configured = || binding.select(Config::read(Path::new(CONFIG))?);
        let approved = configured()?;
        binding_matches(binding, &approved)?;

        let endpoint = Endpoint::pin(&approved)?;
        let socket = endpoint.identity_for(binding.scope)?;
        let listener = Listener::pin(approved.owner_uid, self.gid, self.pid)?;
        let verify_endpoint = || {
            if Endpoint::pin(&approved)?.identity_for(binding.scope)? != socket {
                return Err(io::ErrorKind::NotConnected.into());
            }
            listener.verify_socket(&approved.socket, socket)
        };

        verify_endpoint()?;
        let version = endpoint
            .get_with_peer("/version", MAX_VERSION_BYTES, |peer| {
                listener.verify_peer(peer)
            })
            .await?;
        verify_endpoint()?;
        verify_version(&version)?;
        let list = endpoint
            .get_with_peer(NATIVE_LIST, MAX_LIST_BYTES, |peer| {
                listener.verify_peer(peer)
            })
            .await?;
        verify_endpoint()?;
        verify_native_row(binding.container, &list)?;
        if !approved.same_configuration(&configured()?) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        verify_endpoint()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ApiVersion {
    version: String,
    components: Vec<Named<EngineVersion>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EngineVersion {
    name: String,
    version: Option<String>,
}

fn verify_version(bytes: &[u8]) -> io::Result<()> {
    let Named(api): Named<ApiVersion> = serde_json::from_slice(bytes)?;
    let engines = api.components.iter().filter_map(|Named(component)| {
        matches!(component.name.as_str(), "Podman Engine" | "Engine")
            .then_some((component.name.as_str(), component.version.as_deref()))
    });
    if api.version != VERSION || !engines.eq([("Podman Engine", Some(VERSION))]) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeRow {
    id: String,
    state: String,
    pid: u32,
    pod: String,
    pod_name: String,
    is_infra: bool,
    exited: bool,
    labels: BTreeMap<String, String>,
}

struct Named<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Named<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Named<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Named)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn binding_matches(request: &StoppedBinding<'_>, instance: &Instance) -> io::Result<()> {
    if !matches!(request.scope, Scope::Rootless(Runtime::Podman, _))
        || !identifier(request.instance)
        || !full_id(request.target)
        || !full_id(request.container)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let binding = instance
        .bindings
        .iter()
        .find(|binding| binding.container_id == request.container && binding.compose.is_none())
        .ok_or(io::ErrorKind::PermissionDenied)?;
    if instance.target_id(binding.target_key())? != request.target {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn verify_native_row(container: &str, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_LIST_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let [Named(row)]: [Named<NativeRow>; 1] = serde_json::from_slice(bytes)?;
    if row.id != container
        || row.state != "created"
        || row.pid != 0
        || !row.pod.is_empty()
        || !row.pod_name.is_empty()
        || row.is_infra
        || row.exited
        || row.labels.keys().any(|label| {
            label.starts_with("com.docker.compose.") || label.starts_with("io.podman.compose.")
        })
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[test]
#[ignore = "requires root in the disposable offline QEMU Podman inventory fixture"]
fn stock_native_list_matches_protected_binding() {
    tests::check_stock_response();
}
