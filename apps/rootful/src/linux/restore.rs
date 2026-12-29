use std::fs::{File, Metadata};
use std::io::Write;
use std::os::unix::fs::MetadataExt;

use palladium_firewall::contract::v2::Target;
use palladium_firewall_guard::Guard;
use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, ResolveFlags, openat2, renameat_with, statat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::linux::engine::Endpoint;
use crate::linux::store::{self, Assignment};
use crate::linux::{Engine, Error, Plan, full_id, runtime};

const CONFIG: &str = "/etc/palladium";
const DIRECTORY: &str = "/etc/palladium/rootful-restore";
const MAX_INTENT: u64 = 4096;
const VERSION: u32 = 1;

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u32,
    engine: Engine,
    target: Target,
    container_id: String,
    image_id: String,
    nonce: [u8; 16],
    generation: u64,
    assignment: [u8; 32],
    metadata: [u8; 32],
}

impl Intent {
    fn new(plan: &Plan, assignment: [u8; 32], metadata: [u8; 32]) -> Self {
        Self {
            version: VERSION,
            engine: plan.engine,
            target: plan.target.clone(),
            container_id: plan.container_id.clone(),
            image_id: plan.image_id.clone(),
            nonce: plan.nonce,
            generation: plan.generation,
            assignment,
            metadata,
        }
    }

    fn current(assignment: &Assignment, socket: &Endpoint) -> Result<Self, Error> {
        let plan = &assignment.plan;
        let container = plan.inspect_at(socket)?;
        let info = socket.inspect(&["info", "--format", "{{json .}}"])?;
        let network = socket.inspect(&["network", "inspect", "--", &plan.network])?;
        let metadata = fingerprint(plan, &container, &info, &network)?;
        socket.recheck()?;
        Ok(Self::new(plan, assignment.digest(), metadata))
    }
}

fn fingerprint(
    plan: &Plan,
    container: &Value,
    info: &Value,
    networks: &Value,
) -> Result<[u8; 32], Error> {
    let [network] = networks.as_array().ok_or(Error::Engine)?.as_slice() else {
        return Err(Error::Engine);
    };
    let network_id = network["Id"]
        .as_str()
        .filter(|id| full_id(id))
        .ok_or(Error::Engine)?;
    let endpoint = &container["NetworkSettings"]["Networks"][&plan.network];
    let runtime = &info["Runtimes"]["palladium"];
    if plan.engine != Engine::Docker
        || network["Name"] != plan.network
        || network["Scope"] != "local"
        || network["Driver"] != "bridge"
        || !endpoint.is_object()
        || !matches!(&endpoint["NetworkID"], Value::Null | Value::String(_))
        || endpoint["NetworkID"]
            .as_str()
            .is_some_and(|id| !id.is_empty() && id != network_id)
    {
        return Err(Error::Engine);
    }
    if info["OSType"] != "linux"
        || runtime["path"] != runtime::ADAPTER_RUNTIME
        || !(runtime["runtimeArgs"].is_null()
            || runtime["runtimeArgs"].as_array().is_some_and(Vec::is_empty))
    {
        return Err(Error::Engine);
    }
    for field in [
        &container["Name"],
        &container["Created"],
        &info["ID"],
        &info["ServerVersion"],
        &info["DockerRootDir"],
        &info["Driver"],
        &info["CgroupDriver"],
        &info["CgroupVersion"],
    ] {
        if field.as_str().is_none_or(str::is_empty) {
            return Err(Error::Engine);
        }
    }

    // Include bridge configuration and this container's endpoint settings, but
    // exclude live peers and engine counters. Persist only the digest.
    let mut network = network.as_object().ok_or(Error::Engine)?.clone();
    network.remove("Containers");
    let mut metadata = json!({
        "container": {
            "name": container["Name"],
            "created": container["Created"],
            "config": container["Config"],
            "host_config": container["HostConfig"],
            "endpoint": endpoint,
        },
        "engine": {
            "id": info["ID"],
            "version": info["ServerVersion"],
            "data_root": info["DockerRootDir"],
            "storage_driver": info["Driver"],
            "cgroup_driver": info["CgroupDriver"],
            "cgroup_version": info["CgroupVersion"],
            "runtime": runtime,
        },
        "network": network,
    });
    metadata.sort_all_objects();
    let bytes = serde_json::to_vec(&metadata).map_err(|_| Error::Restore)?;
    Ok(Sha256::digest(bytes).into())
}

fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

struct IntentStore {
    directory: File,
    name: String,
}

impl IntentStore {
    fn directory() -> Result<File, Error> {
        let parent = store::open(CONFIG, OFlags::RDONLY | OFlags::DIRECTORY)?.metadata()?;
        if parent.uid() != 0 || parent.mode() & 0o022 != 0 {
            return Err(Error::Restore);
        }
        let directory = store::open(DIRECTORY, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let meta = directory.metadata()?;
        if meta.uid() != 0 || meta.mode() & 0o7777 != 0o700 {
            return Err(Error::Restore);
        }
        Ok(directory)
    }

    fn new(assignment: &Assignment) -> Result<Self, Error> {
        Ok(Self {
            directory: Self::directory()?,
            name: format!("{}.json", assignment.plan.container_id),
        })
    }

    fn recheck_directory(&self) -> Result<(), Error> {
        let current = Self::directory()?.metadata()?;
        if identity(&current) != identity(&self.directory.metadata()?) {
            return Err(Error::Restore);
        }
        Ok(())
    }

    fn open(&self, name: &str, flags: OFlags) -> Result<File, Error> {
        self.recheck_directory()?;
        let file = File::from(
            openat2(
                &self.directory,
                name,
                flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::from_raw_mode(if flags.contains(OFlags::CREATE) {
                    0o600
                } else {
                    0
                }),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .map_err(|_| Error::Restore)?,
        );
        let meta = file.metadata()?;
        if meta.uid() != 0 || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1 || !meta.is_file()
        {
            return Err(Error::Restore);
        }
        Ok(file)
    }

    fn seal(&self, intent: &Intent) -> Result<(), Error> {
        let bytes = serde_json::to_vec(intent).map_err(|_| Error::Restore)?;
        self.recheck_directory()?;
        if !matches!(
            statat(&self.directory, &*self.name, AtFlags::SYMLINK_NOFOLLOW),
            Err(Errno::NOENT)
        ) {
            return Err(Error::Restore);
        }
        let pending = format!(".{}.pending", self.name);
        let mut file = self.open(&pending, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        self.recheck_directory()?;
        renameat_with(
            &self.directory,
            &*pending,
            &self.directory,
            &*self.name,
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| Error::Restore)?;
        self.directory.sync_all()?;
        self.recheck(&file, intent)
    }

    fn read(file: &File) -> Result<Intent, Error> {
        let bytes = store::read(file, MAX_INTENT).map_err(|_| Error::Restore)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Restore)
    }

    fn recheck(&self, locked: &File, expected: &Intent) -> Result<(), Error> {
        let current = self.open(&self.name, OFlags::RDONLY)?;
        if identity(&current.metadata()?) != identity(&locked.metadata()?)
            || &Self::read(&current)? != expected
        {
            return Err(Error::Restore);
        }
        Ok(())
    }
}

impl Assignment {
    fn restore_endpoint(&self) -> Result<Endpoint, Error> {
        if self.plan.engine != Engine::Docker {
            return Err(Error::Restore);
        }
        self.recheck()?;
        self.require_idle()?;
        self.plan.engine.endpoint()
    }

    pub(crate) fn seal_restore(&self, guard: &Guard) -> Result<(), Error> {
        let socket = self.restore_endpoint()?;
        let store = IntentStore::new(self)?;
        let _admission = guard.admit()?;
        let intent = Intent::current(self, &socket)?;
        self.recheck()?;
        self.require_idle()?;
        store.seal(&intent)
    }

    pub(crate) fn restore_guard(&self, guard: &Guard) -> Result<(), Error> {
        let socket = self.restore_endpoint()?;
        let store = IntentStore::new(self)?;
        let lock = store.open(&store.name, OFlags::RDONLY)?;
        lock.try_lock().map_err(|_| Error::Restore)?;
        let intent = IntentStore::read(&lock)?;
        self.check_restore(&socket, &store, &lock, &intent)?;
        guard.install()?;
        let _admission = guard.admit()?;
        self.check_restore(&socket, &store, &lock, &intent)
    }

    fn check_restore(
        &self,
        socket: &Endpoint,
        store: &IntentStore,
        lock: &File,
        expected: &Intent,
    ) -> Result<(), Error> {
        if &Intent::current(self, socket)? != expected {
            return Err(Error::Restore);
        }
        self.recheck()?;
        self.require_idle()?;
        store.recheck(lock, expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::fixture;

    fn metadata(plan: &Plan) -> (Value, Value, Value) {
        let network_id = "d".repeat(64);
        let container = json!({
            "Name": "/known",
            "Created": "2025-01-01T00:00:00Z",
            "Config": {"Env": ["TOKEN=example"], "Cmd": ["exit", "0"]},
            "HostConfig": {"RestartPolicy": {"Name": "no"}},
            "NetworkSettings": {"Networks": {&plan.network: {"NetworkID": network_id}}},
        });
        let info = json!({
            "ID": "test-engine-id",
            "OSType": "linux",
            "ServerVersion": "26.1.5",
            "DockerRootDir": "/var/lib/docker",
            "Driver": "overlay2",
            "CgroupDriver": "systemd",
            "CgroupVersion": "2",
            "Runtimes": {"palladium": {"path": runtime::ADAPTER_RUNTIME}},
        });
        let networks = json!([{
            "Id": network_id,
            "Name": plan.network,
            "Scope": "local",
            "Driver": "bridge",
            "IPAM": {"Config": [{"Subnet": "192.0.2.0/24"}]},
            "Containers": {},
        }]);
        (container, info, networks)
    }

    #[test]
    fn exact_assignment_and_metadata_are_required() {
        let plan = fixture(Engine::Docker);
        let intent = Intent::new(&plan, [1; 32], [2; 32]);
        let bytes = serde_json::to_vec(&intent).unwrap();
        assert_eq!(serde_json::from_slice::<Intent>(&bytes).unwrap(), intent);
        assert_ne!(Intent::new(&plan, [4; 32], [2; 32]), intent);
        assert_ne!(Intent::new(&plan, [1; 32], [4; 32]), intent);
        for field in [
            "version",
            "engine",
            "target",
            "container_id",
            "image_id",
            "nonce",
            "generation",
            "assignment",
            "metadata",
        ] {
            let mut value = serde_json::to_value(&intent).unwrap();
            value.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<Intent>(value).is_err());
        }
        let mut changed = plan;
        changed.generation += 1;
        assert_ne!(Intent::new(&changed, [1; 32], [2; 32]), intent);
        changed.generation -= 1;
        changed.target.id = "e".repeat(64);
        assert_ne!(Intent::new(&changed, [1; 32], [2; 32]), intent);
        changed.target = intent.target.clone();
        changed.nonce = [9; 16];
        assert_ne!(Intent::new(&changed, [1; 32], [2; 32]), intent);
    }

    #[test]
    fn fingerprints_name_config_engine_and_bridge_without_live_counters() {
        let plan = fixture(Engine::Docker);
        let (container, info, networks) = metadata(&plan);
        let baseline = fingerprint(&plan, &container, &info, &networks).unwrap();
        let mut changed = container.clone();
        changed["Name"] = json!("/renamed");
        assert_ne!(
            fingerprint(&plan, &changed, &info, &networks).unwrap(),
            baseline
        );
        changed = container.clone();
        changed["Config"]["Env"] = json!(["TOKEN=other"]);
        assert_ne!(
            fingerprint(&plan, &changed, &info, &networks).unwrap(),
            baseline
        );

        let mut changed_info = info.clone();
        changed_info["ID"] = json!("different-engine-id");
        assert_ne!(
            fingerprint(&plan, &container, &changed_info, &networks).unwrap(),
            baseline
        );
        changed_info = info.clone();
        changed_info["Runtimes"]["palladium"]["path"] = json!("/usr/sbin/runc");
        assert!(fingerprint(&plan, &container, &changed_info, &networks).is_err());

        let mut changed_bridge = networks.clone();
        changed_bridge[0]["Id"] = json!("e".repeat(64));
        assert!(fingerprint(&plan, &container, &info, &changed_bridge).is_err());
        changed = container.clone();
        changed["NetworkSettings"]["Networks"][&plan.network]["NetworkID"] = json!("e".repeat(64));
        assert_ne!(
            fingerprint(&plan, &changed, &info, &changed_bridge).unwrap(),
            baseline
        );

        changed_bridge = networks.clone();
        changed_bridge[0]["Containers"]["other"] = json!({"Name":"unrelated"});
        changed_info = info.clone();
        changed_info["ContainersRunning"] = json!(42);
        assert_eq!(
            fingerprint(&plan, &container, &changed_info, &changed_bridge).unwrap(),
            baseline
        );
    }
}
