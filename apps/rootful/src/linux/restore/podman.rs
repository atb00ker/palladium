//! A comparison cannot establish continuity. An administrator can copy or roll back a store.
mod installation;
mod launch;
mod origin;

use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;

use palladium_firewall_guard::Guard;
use rustix::fs::OFlags;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::linux::engine::Endpoint;
pub(crate) use crate::linux::restore::podman::installation::install;
pub(crate) use crate::linux::restore::podman::launch::enroll_acquisition;
pub(crate) use crate::linux::restore::podman::launch::{
    authorize, callback, labelled, reconcile, recover, report, seal_stopped, start, start_managed,
    start_with_stop, stop_post,
};
#[cfg(debug_assertions)]
pub(crate) use crate::linux::restore::podman::launch::{publish_acquisition, verify_acquisition};
use crate::linux::restore::{IntentStore, lease};
use crate::linux::store::{self, RestoreDirectory};
use crate::linux::{Engine, Error, Plan, full_id};

pub(crate) const OWNER_START: &str = "podman-managed-start-with-stop";
pub(crate) const OWNER_STOP: &str = "podman-managed-stop-post";

const GRAPH_ROOT: &str = "/var/lib/containers/storage";
const ANCHOR: &str = "store-id";
const MAX_BASELINE: u64 = 1024;

#[derive(Serialize)]
struct Snapshot {
    version: u32,
    assignment: [u8; 32],
    anchor: [u8; 32],
    metadata: [u8; 32],
}

fn fingerprint(
    plan: &Plan,
    container: &Value,
    info: &Value,
    networks: &Value,
) -> Result<[u8; 32], Error> {
    metadata_digest(&metadata(plan, container, info, networks)?)
}

fn metadata(
    plan: &Plan,
    container: &Value,
    info: &Value,
    networks: &Value,
) -> Result<Value, Error> {
    let [network] = networks.as_array().ok_or(Error::Engine)?.as_slice() else {
        return Err(Error::Engine);
    };
    let endpoint = &container["NetworkSettings"]["Networks"][&plan.network];
    let host = &info["host"];
    let store = &info["store"];
    if network["name"] != plan.network
        || network["driver"] != "bridge"
        || !network["id"].as_str().is_some_and(full_id)
        || endpoint["NetworkID"] != network["id"]
        || host["cgroupManager"] != "systemd"
        || host["cgroupVersion"] != "v2"
        || host["networkBackend"] != "netavark"
        || store["graphRoot"] != GRAPH_ROOT
        || store["graphDriverName"] != "overlay"
    {
        return Err(Error::Engine);
    }
    for field in [
        &container["Created"],
        &container["Name"],
        &network["network_interface"],
    ] {
        if field.as_str().is_none_or(str::is_empty) {
            return Err(Error::Engine);
        }
    }
    for field in [
        &info["version"],
        &host["ociRuntime"],
        &host["networkBackendInfo"],
    ] {
        if field.as_object().is_none_or(|fields| fields.is_empty()) {
            return Err(Error::Engine);
        }
    }

    let mut bridge = network.as_object().ok_or(Error::Engine)?.clone();
    bridge.remove("containers");
    let mut metadata = json!({
        "name": container["Name"],
        "created": container["Created"],
        "config": container["Config"],
        "host_config": container["HostConfig"],
        "oci_runtime": container["OCIRuntime"],
        "endpoint": endpoint,
        "version": info["version"],
        "cgroup_manager": host["cgroupManager"],
        "cgroup_version": host["cgroupVersion"],
        "runtime": host["ociRuntime"],
        "backend": host["networkBackend"],
        "backend_info": host["networkBackendInfo"],
        "graph_root": store["graphRoot"],
        "storage_driver": store["graphDriverName"],
        "bridge": bridge,
    });
    metadata.sort_all_objects();
    Ok(metadata)
}

fn metadata_digest(value: &Value) -> Result<[u8; 32], Error> {
    Ok(Sha256::digest(serde_json::to_vec(value).map_err(|_| Error::Restore)?).into())
}

fn sample(plan: &Plan, socket: &Endpoint) -> Result<[u8; 32], Error> {
    plan.verify_stopped()?;
    let container = plan.inspect_at(socket)?;
    let info = socket.inspect(&["info", "--format=json"])?;
    let networks = socket.inspect(&["network", "inspect", "--", &plan.network])?;
    socket.recheck()?;
    fingerprint(plan, &container, &info, &networks)
}

fn observe(plan: &Plan) -> Result<[u8; 32], Error> {
    let socket = plan.engine.endpoint()?;
    let metadata = sample(plan, &socket)?;
    if sample(plan, &socket)? != metadata {
        return Err(Error::Engine);
    }
    Ok(metadata)
}

struct Source<'a> {
    store: &'a IntentStore,
    anchors: &'a RestoreDirectory,
    assignment: File,
    bytes: Vec<u8>,
    plan: Plan,
    guard: Guard,
    digest: [u8; 32],
    anchor: File,
    token: Vec<u8>,
}

impl<'a> Source<'a> {
    fn open(
        store: &'a IntentStore,
        id: &str,
        anchors: &'a RestoreDirectory,
    ) -> Result<Self, Error> {
        lease::require_absent(&store.directory, id)?;
        Self::read(store, id, anchors)
    }

    fn read(
        store: &'a IntentStore,
        id: &str,
        anchors: &'a RestoreDirectory,
    ) -> Result<Self, Error> {
        let assignment = store.completed(&store.assignment)?;
        let bytes = store::read(&assignment, store::MAX_ASSIGNMENT)?;
        let (plan, digest) = store::parse_assignment(id, &bytes)?;
        if plan.engine != Engine::Podman {
            return Err(Error::Restore);
        }
        plan.instance()?;
        let guard = plan.guard()?;
        let anchor = anchors.private(ANCHOR, OFlags::RDONLY)?;
        let token = store::read(&anchor, 32)?;
        if token.len() != 32 || token == [0; 32] {
            return Err(Error::Restore);
        }
        Ok(Self {
            store,
            anchors,
            assignment,
            bytes,
            plan,
            guard,
            digest,
            anchor,
            token,
        })
    }

    fn recheck(&self) -> Result<(), Error> {
        lease::require_absent(&self.store.directory, &self.plan.container_id)?;
        self.recheck_inputs()
    }

    fn recheck_inputs(&self) -> Result<(), Error> {
        let current = self.anchors.private(ANCHOR, OFlags::RDONLY)?;
        if store::identity(&current)? != store::identity(&self.anchor)?
            || store::read(&current, 32)? != self.token
        {
            return Err(Error::Restore);
        }
        self.store.recheck(
            &self.store.assignment,
            &self.assignment,
            store::MAX_ASSIGNMENT,
            &self.bytes,
        )
    }

    fn snapshot(
        &self,
        inspect: impl FnOnce(&Plan) -> Result<[u8; 32], Error>,
    ) -> Result<Vec<u8>, Error> {
        let metadata = inspect(&self.plan)?;
        self.recheck()?;
        snapshot_bytes(self.digest, &self.token, metadata)
    }
}

fn snapshot_bytes(
    assignment: [u8; 32],
    token: &[u8],
    metadata: [u8; 32],
) -> Result<Vec<u8>, Error> {
    let snapshot = Snapshot {
        version: 1,
        assignment,
        anchor: Sha256::digest(token).into(),
        metadata,
    };
    let mut result = serde_json::to_vec(&snapshot).map_err(|_| Error::Restore)?;
    result.push(b'\n');
    Ok(result)
}

fn measure(
    store: &IntentStore,
    id: &str,
    anchors: &RestoreDirectory,
    inspect: impl FnOnce(&Plan) -> Result<[u8; 32], Error>,
) -> Result<Vec<u8>, Error> {
    Source::open(store, id, anchors)?.snapshot(inspect)
}

fn anchors() -> Result<RestoreDirectory, Error> {
    let graph = store::open(GRAPH_ROOT, OFlags::RDONLY | OFlags::DIRECTORY)?.metadata()?;
    if graph.uid() != 0 || graph.mode() & 0o022 != 0 {
        return Err(Error::Restore);
    }
    let directory = RestoreDirectory::open(&format!("{GRAPH_ROOT}/.palladium"))?;
    if directory.private(ANCHOR, OFlags::RDONLY)?.metadata()?.dev() != graph.dev() {
        return Err(Error::Restore);
    }
    Ok(directory)
}

pub(crate) fn snapshot(id: &str) -> Result<(), Error> {
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let bytes = measure(&store, id, &anchors()?, observe)?;
    io::stdout().lock().write_all(&bytes)?;
    Ok(())
}

fn compare(
    store: &IntentStore,
    id: &str,
    sample: impl FnOnce() -> Result<Vec<u8>, Error>,
) -> Result<(), Error> {
    let name = format!("{id}.podman");
    let baseline = store.completed(&name)?;
    let approved = store::read(&baseline, MAX_BASELINE)?;
    if sample()? != approved {
        return Err(Error::Restore);
    }
    store.recheck(&name, &baseline, MAX_BASELINE, &approved)
}

pub(crate) fn preflight(id: &str) -> Result<(), Error> {
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    compare(&store, id, || measure(&store, id, &anchors()?, observe))?;
    writeln!(
        io::stdout().lock(),
        "observations_match Store continuity is unproven. No launch authorized."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::linux::fixture;
    use crate::linux::restore::tests::TestDirectory;

    fn metadata(plan: &Plan) -> (Value, Value, Value) {
        let network_id = "d".repeat(64);
        let container = json!({
            "Created": "2026-12-01T00:00:00Z", "Name":"subject",
            "NetworkSettings":{"Networks":{&plan.network: {"NetworkID":network_id}}},
            "Config":{"Env":["PRIVATE=example"]},
            "HostConfig": {"CgroupParent": plan.slice()},
            "OCIRuntime": "/usr/lib/palladium/palladium-rootful",
        });
        let info = json!({
            "version":{"Version":"5.4.2"},
            "host":{"cgroupManager":"systemd","cgroupVersion":"v2","networkBackend":"netavark",
                "ociRuntime":{"name":"crun"},"networkBackendInfo":{"version":"1.14.0"}},
            "store":{"graphRoot":GRAPH_ROOT, "graphDriverName":"overlay"},
        });
        let networks = json!([{
            "name": plan.network,"id":network_id,"driver":"bridge",
            "network_interface":"podman2","subnets":[{"subnet":"192.0.2.0/24"}],
        }]);
        (container, info, networks)
    }

    #[test]
    fn binds_engine_container_and_bridge_without_live_counters() {
        let plan = fixture(Engine::Podman);
        let (mut container, mut info, mut networks) = metadata(&plan);
        let baseline = fingerprint(&plan, &container, &info, &networks).unwrap();
        networks[0]["containers"] = json!({"other":{"name":"unrelated"}});
        info["store"]["graphRootUsed"] = json!(17);
        info["host"]["id"] = json!("untrusted");
        assert_eq!(
            fingerprint(&plan, &container, &info, &networks).unwrap(),
            baseline
        );
        for (path, changed) in [
            ("/Created", json!("changed")),
            ("/Name", json!("different")),
            ("/HostConfig/CgroupParent", json!("other.slice")),
            ("/Config/Env", json!([])),
            ("/OCIRuntime", json!("/usr/bin/crun")),
        ] {
            let mut other = container.clone();
            *other.pointer_mut(path).unwrap() = changed;
            assert_ne!(
                fingerprint(&plan, &other, &info, &networks).unwrap(),
                baseline
            );
        }
        info["version"]["Version"] = json!("5.5");
        assert_ne!(
            fingerprint(&plan, &container, &info, &networks).unwrap(),
            baseline
        );
        info["version"]["Version"] = json!("5.4.2");
        networks[0]["subnets"] = json!([]);
        assert_ne!(
            fingerprint(&plan, &container, &info, &networks).unwrap(),
            baseline
        );
        networks[0]["id"] = json!("a".repeat(64));
        assert!(fingerprint(&plan, &container, &info, &networks).is_err());
        container["NetworkSettings"]["Networks"][&plan.network]["NetworkID"] =
            networks[0]["id"].clone();
        assert_ne!(
            fingerprint(&plan, &container, &info, &networks).unwrap(),
            baseline
        );
    }

    #[test]
    fn refuses_unsupported_store_or_missing_engine_evidence() {
        let plan = fixture(Engine::Podman);
        let (container, info, networks) = metadata(&plan);
        for (path, changed) in [
            ("/store/graphRoot", json!("/other")),
            ("/store/graphDriverName", json!("vfs")),
            ("/host/cgroupManager", json!("cgroupfs")),
            ("/host/cgroupVersion", json!("v1")),
            ("/host/networkBackend", json!("cni")),
            ("/host/networkBackendInfo", json!({})),
            ("/host/ociRuntime", Value::Null),
            ("/version", Value::Null),
        ] {
            let mut other = info.clone();
            *other.pointer_mut(path).unwrap() = changed;
            assert!(fingerprint(&plan, &container, &other, &networks).is_err());
        }
    }

    pub(super) fn assignment(store: &IntentStore, id: &str) -> Vec<u8> {
        let bytes = serde_json::to_vec(&json!({
            "engine":"podman","instance":"podman-main","container_id":id,"image_id":"c".repeat(64),
            "target":{"kind":"container","id":"a".repeat(64)},"network":"bridge1",
            "nonce":vec![1;16],"generation":1,"rule":{"mode":"block","sites":[]},
        }))
        .unwrap();
        store
            .directory
            .publish(&store.assignment, &bytes, || Ok(()))
            .unwrap();
        bytes
    }

    #[test]
    fn comparison_never_adopts_drift_or_creates_records() {
        let temp = TestDirectory::new();
        let anchors = TestDirectory::new();
        let id = "b".repeat(64);
        assert!(IntentStore::existing(temp.protected(), &id).is_err());
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
        let store = IntentStore::lock(temp.protected(), &id).unwrap();
        assert!(IntentStore::existing(temp.protected(), &id).is_err());
        let bytes = assignment(&store, &id);
        let sample = || measure(&store, &id, &anchors.protected(), |_| Ok([3; 32]));
        let verify = || compare(&store, &id, sample);
        assert!(sample().is_err());
        anchors
            .protected()
            .publish(ANCHOR, &[7; 32], || Ok(()))
            .unwrap();
        let baseline = sample().unwrap();
        assert!(verify().is_err());
        let name = format!("{id}.podman");
        store
            .directory
            .publish(&name, &baseline, || Ok(()))
            .unwrap();
        verify().unwrap();
        let path = temp.0.join(&store.assignment);
        fs::write(&path, [bytes.as_slice(), b" "].concat()).unwrap();
        assert!(verify().is_err());
        fs::write(&path, &bytes).unwrap();
        assert!(
            compare(&store, &id, || measure(
                &store,
                &id,
                &anchors.protected(),
                |_| Ok([4; 32])
            ))
            .is_err()
        );
        let anchor = anchors.0.join(ANCHOR);
        for changed in [vec![2; 32], vec![7; 31], vec![7; 33], vec![0; 32]] {
            fs::write(&anchor, changed).unwrap();
            assert!(verify().is_err());
        }
        fs::write(&anchor, [7; 32]).unwrap();
        verify().unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(verify().is_err());
        fs::remove_file(&anchor).unwrap();
        symlink(&path, &anchor).unwrap();
        assert!(verify().is_err());
        assert_eq!(fs::read(temp.0.join(name)).unwrap(), baseline);
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 3);
    }

    #[test]
    fn rechecks_anchor_assignment_marker_and_baseline() {
        let temp = TestDirectory::new();
        let anchors = TestDirectory::new();
        let id = "b".repeat(64);
        let store = IntentStore::lock(temp.protected(), &id).unwrap();
        assignment(&store, &id);
        anchors
            .protected()
            .publish(ANCHOR, &[7; 32], || Ok(()))
            .unwrap();
        let anchor = anchors.0.join(ANCHOR);
        let name = format!("{id}.podman");
        let baseline = measure(&store, &id, &anchors.protected(), |_| Ok([3; 32])).unwrap();
        store
            .directory
            .publish(&name, &baseline, || Ok(()))
            .unwrap();
        for path in [anchor, temp.0.join(&store.assignment), temp.0.join(name)] {
            let result = compare(&store, &id, || {
                measure(&store, &id, &anchors.protected(), |_| {
                    let bytes = fs::read(&path)?;
                    fs::remove_file(&path)?;
                    fs::write(&path, bytes)?;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
                    Ok([3; 32])
                })
            });
            assert!(result.is_err());
        }
        assert!(measure(&store, &id, &anchors.protected(), |_| Err(Error::Engine)).is_err());
        assert!(
            measure(&store, &id, &anchors.protected(), |_| {
                store
                    .directory
                    .publish(&lease::marker(&id), &[4; 32], || Ok(()))?;
                Ok([3; 32])
            })
            .is_err()
        );
        assert!(
            measure(&store, &id, &anchors.protected(), |_| panic!(
                "unexpected inspection"
            ))
            .is_err()
        );
    }
}
