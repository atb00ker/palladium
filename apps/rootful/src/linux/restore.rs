pub(super) mod completion;
mod inventory;
pub(super) mod lease;
mod metadata;
mod pidfd;
pub(super) mod podman;
mod record;
pub(super) mod recovery;
mod staged;
mod start;
pub(super) mod status;

use std::fs::File;
use std::os::unix::fs::MetadataExt;

use palladium_firewall::contract::v2::Target;
use palladium_firewall_guard::Guard;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::linux::engine::Endpoint;
use crate::linux::restore::completion::Completed;
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Engine, Error, Plan, full_id, runtime};

const CONFIG: &str = "/etc/palladium";
const DIRECTORY: &str = "/etc/palladium/rootful-restore";
const MAX_INTENT: u64 = 4096;
const VERSION: u32 = 1;
const STABLE_DOCKER_26: u32 = 2;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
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
    fn supported(&self) -> bool {
        matches!(self.version, VERSION | STABLE_DOCKER_26)
    }

    fn new(plan: &Plan, assignment: [u8; 32], metadata: [u8; 32], version: u32) -> Self {
        Self {
            version,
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

    fn current(
        plan: &Plan,
        digest: [u8; 32],
        socket: &Endpoint,
        version: u32,
    ) -> Result<Self, Error> {
        plan.verify_stopped()?;
        let container = plan.inspect_at(socket)?;
        let info = socket.inspect(&["info", "--format", "{{json .}}"])?;
        let network = socket.inspect(&["network", "inspect", "--", &plan.network])?;
        let metadata = fingerprint(plan, &container, &info, &network, version)?;
        socket.recheck()?;
        Ok(Self::new(plan, digest, metadata, version))
    }
}

fn fingerprint(
    plan: &Plan,
    container: &Value,
    info: &Value,
    networks: &Value,
    version: u32,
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
    let (host, endpoint) = match version {
        VERSION => (container["HostConfig"].clone(), endpoint.clone()),
        STABLE_DOCKER_26 => metadata::docker_26(plan, container, info, endpoint, network_id)?,
        _ => return Err(Error::Restore),
    };
    let mut metadata = json!({
        "container": {
            "name": container["Name"],
            "created": container["Created"],
            "config": container["Config"],
            "host_config": host,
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

struct IntentStore {
    directory: RestoreDirectory,
    lock_name: String,
    lock: File,
    seal: String,
    assignment: String,
}

impl IntentStore {
    fn directory() -> Result<RestoreDirectory, Error> {
        let parent = store::open(CONFIG, OFlags::RDONLY | OFlags::DIRECTORY)?.metadata()?;
        if parent.uid() != 0 || parent.mode() & 0o022 != 0 {
            return Err(Error::Restore);
        }
        RestoreDirectory::open(DIRECTORY)
    }

    fn new(id: &str) -> Result<Self, Error> {
        Self::lock(Self::directory()?, id)
    }

    fn lock(directory: RestoreDirectory, id: &str) -> Result<Self, Error> {
        lease::require_absent(&directory, id)?;
        let store = Self::lock_subject(directory, id)?;
        lease::require_absent(&store.directory, id)?;
        Ok(store)
    }

    fn lock_subject(directory: RestoreDirectory, id: &str) -> Result<Self, Error> {
        let lock_name = format!("{id}.lock");
        let lock = directory.private(&lock_name, OFlags::CREATE | OFlags::RDWR)?;
        lock.try_lock().map_err(|_| Error::Restore)?;
        Self::from_locked(directory, id, lock)
    }

    fn existing(directory: RestoreDirectory, id: &str) -> Result<Self, Error> {
        let lock = directory.private(&format!("{id}.lock"), OFlags::RDONLY)?;
        lock.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => Error::Pending,
            std::fs::TryLockError::Error(_) => Error::Restore,
        })?;
        Self::from_locked(directory, id, lock)
    }

    fn from_locked(directory: RestoreDirectory, id: &str, lock: File) -> Result<Self, Error> {
        let store = Self {
            directory,
            lock_name: format!("{id}.lock"),
            lock,
            seal: format!("{id}.json"),
            assignment: format!("{id}.assignment"),
        };
        store.recheck_lock()?;
        Ok(store)
    }

    fn recheck_lock(&self) -> Result<(), Error> {
        let current = self.directory.private(&self.lock_name, OFlags::RDONLY)?;
        if store::identity(&current)? != store::identity(&self.lock)? {
            return Err(Error::Restore);
        }
        Ok(())
    }

    fn completed(&self, name: &str) -> Result<File, Error> {
        self.recheck_lock()?;
        if !self.directory.absent(&format!(".{name}.pending"))? {
            return Err(Error::Restore);
        }
        self.directory.private(name, OFlags::RDONLY)
    }

    fn recheck(&self, name: &str, observed: &File, max: u64, bytes: &[u8]) -> Result<(), Error> {
        if !self.directory.absent(&format!(".{name}.pending"))? {
            return Err(Error::Restore);
        }
        self.recheck_file(name, observed, max, bytes)
    }

    fn recheck_file(
        &self,
        name: &str,
        observed: &File,
        max: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        self.recheck_lock()?;
        let current = self.directory.private(name, OFlags::RDONLY)?;
        if store::identity(&current)? != store::identity(observed)?
            || store::read(&current, max)? != bytes
        {
            return Err(Error::Restore);
        }
        Ok(())
    }

    fn check_seal(&self, plan: &Plan, digest: [u8; 32], socket: &Endpoint) -> Result<Seal, Error> {
        let seal = self.read_seal(plan, digest)?;
        if seal.intent != Intent::current(plan, digest, socket, seal.intent.version)? {
            return Err(Error::Restore);
        }
        seal.recheck(self)?;
        Ok(seal)
    }

    fn read_seal(&self, plan: &Plan, digest: [u8; 32]) -> Result<Seal, Error> {
        let file = self.completed(&self.seal)?;
        let bytes = store::read(&file, MAX_INTENT)?;
        let intent: Intent = serde_json::from_slice(&bytes).map_err(|_| Error::Restore)?;
        if !intent.supported()
            || intent != Intent::new(plan, digest, intent.metadata, intent.version)
        {
            return Err(Error::Restore);
        }
        Ok(Seal {
            file,
            bytes,
            intent,
        })
    }
}

struct Seal {
    intent: Intent,
    file: File,
    bytes: Vec<u8>,
}

impl Seal {
    fn recheck(&self, store: &IntentStore) -> Result<(), Error> {
        store.recheck(&store.seal, &self.file, MAX_INTENT, &self.bytes)
    }
}

fn endpoint(plan: &Plan) -> Result<Endpoint, Error> {
    if plan.engine != Engine::Docker {
        return Err(Error::Restore);
    }
    plan.engine.endpoint()
}

impl Assignment {
    fn restore_endpoint(&self) -> Result<Endpoint, Error> {
        self.recheck()?;
        self.require_idle()?;
        endpoint(&self.plan)
    }

    pub(crate) fn seal_restore(&self, guard: &Guard) -> Result<(), Error> {
        self.write_restore_seal(guard, VERSION)
    }

    pub(super) fn seal_docker_26_restore(&self) -> Result<(), Error> {
        self.write_restore_seal(&self.plan.guard()?, STABLE_DOCKER_26)
    }

    fn write_restore_seal(&self, guard: &Guard, version: u32) -> Result<(), Error> {
        let socket = self.restore_endpoint()?;
        let store = IntentStore::new(&self.plan.container_id)?;
        let _admission = guard.admit()?;
        let intent = Intent::current(&self.plan, self.digest(), &socket, version)?;
        let bytes = serde_json::to_vec(&intent).map_err(|_| Error::Restore)?;
        store.directory.publish(&store.seal, &bytes, || {
            self.recheck()?;
            self.require_idle()?;
            socket.recheck()?;
            store.recheck_lock()
        })
    }

    pub(crate) fn enroll_restore(&self) -> Result<(), Error> {
        let socket = self.restore_endpoint()?;
        let id = &self.plan.container_id;
        let store = IntentStore::existing(IntentStore::directory()?, id)?;
        lease::require_absent(&store.directory, id)?;
        let seal = store.check_seal(&self.plan, self.digest(), &socket)?;
        let bytes = self.bytes()?;
        store.directory.publish(&store.assignment, &bytes, || {
            self.recheck()?;
            self.require_idle()?;
            socket.recheck()?;
            seal.recheck(&store)
        })
    }

    pub(crate) fn restore_guard(&self, guard: &Guard) -> Result<(), Error> {
        let socket = self.restore_endpoint()?;
        let id = &self.plan.container_id;
        let store = IntentStore::existing(IntentStore::directory()?, id)?;
        let completion = Completed::read(&store, id)?;
        let seal = store.check_seal(&self.plan, self.digest(), &socket)?;
        if let Some(completed) = &completion {
            self.approve_completion(&store, completed, &seal)?;
        }
        self.recheck()?;
        self.require_idle()?;
        guard.install()?;
        let _admission = guard.admit()?;
        store.check_seal(&self.plan, self.digest(), &socket)?;
        self.recheck()?;
        self.require_idle()?;
        if let Some(completed) = &completion {
            self.approve_completion(&store, completed, &seal)?;
        }
        seal.recheck(&store)
    }

    fn approve_completion(
        &self,
        store: &IntentStore,
        completed: &Completed,
        seal: &Seal,
    ) -> Result<(), Error> {
        let enrollment = store.completed(&store.assignment)?;
        let bytes = self.bytes()?;
        store.recheck(
            &store.assignment,
            &enrollment,
            store::MAX_ASSIGNMENT,
            &bytes,
        )?;
        completed.approve(store, &self.plan, self.digest(), seal)?;
        store.recheck(
            &store.assignment,
            &enrollment,
            store::MAX_ASSIGNMENT,
            &bytes,
        )?;
        self.recheck()
    }

    pub(crate) fn retire_guard(&self, guard: &Guard) -> Result<(), Error> {
        let id = &self.plan.container_id;
        if let Some(directory) = lease::restore_directory()?
            && (!directory.absent(&lease::marker(id))?
                || !directory.absent(&format!(".{}.pending", lease::marker(id)))?)
        {
            let store = IntentStore::existing(IntentStore::directory()?, id)?;
            let completed = Completed::read(&store, id)?.ok_or(Error::Pending)?;
            let seal = store.read_seal(&self.plan, self.digest())?;
            // The operator owns draining and removal. A missing inspect is not evidence.
            self.approve_completion(&store, &completed, &seal)?;
            self.require_idle()?;
            guard.retire()?;
            return Ok(());
        }
        self.require_idle()?;
        guard.retire()?;
        Ok(())
    }
}

fn require_no_tickets(directory: &RestoreDirectory, id: &str) -> Result<(), Error> {
    for phase in ["armed", "created", "started"] {
        if !directory.absent(&format!("{id}.{phase}"))? {
            return Err(Error::Restore);
        }
    }
    Ok(())
}

fn stage_transient(
    directory: &RestoreDirectory,
    id: &str,
    bytes: &[u8],
    recheck: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let name = format!("{id}.json");
    let pending = format!(".{name}.pending");
    require_no_tickets(directory, id)?;
    if !directory.absent(&pending)? {
        return Err(Error::Restore);
    }
    if directory.absent(&name)? {
        return directory.publish(&name, bytes, || {
            recheck()?;
            require_no_tickets(directory, id)
        });
    }
    // Existing assignments share their inode lock with the OCI operations.
    let locked = directory.private(&name, OFlags::RDONLY)?;
    locked.try_lock().map_err(|_| Error::Restore)?;
    recheck()?;
    require_no_tickets(directory, id)?;
    let current = directory.private(&name, OFlags::RDONLY)?;
    if !directory.absent(&pending)?
        || store::identity(&current)? != store::identity(&locked)?
        || store::read(&current, store::MAX_ASSIGNMENT)? != bytes
    {
        return Err(Error::Restore);
    }
    Ok(())
}

pub(super) fn stage(id: &str) -> Result<(), Error> {
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let completion = Completed::read(&store, id)?;
    let source = store.completed(&store.assignment)?;
    let bytes = store::read(&source, store::MAX_ASSIGNMENT)?;
    let (plan, digest) = store::parse_assignment(id, &bytes)?;
    let socket = endpoint(&plan)?;
    let transient = RestoreDirectory::open(store::ROOT)?;
    let seal = store.check_seal(&plan, digest, &socket)?;
    if let Some(completed) = &completion {
        completed.approve(&store, &plan, digest, &seal)?;
    }
    stage_transient(&transient, id, &bytes, || {
        store.recheck(&store.assignment, &source, store::MAX_ASSIGNMENT, &bytes)?;
        store.check_seal(&plan, digest, &socket)?;
        if let Some(completed) = &completion {
            completed.recheck(&store, id)?;
        }
        seal.recheck(&store)
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::linux::fixture;

    pub(super) struct TestDirectory(pub(super) PathBuf);

    impl TestDirectory {
        pub(super) fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "palladium-restore-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        pub(super) fn protected(&self) -> RestoreDirectory {
            RestoreDirectory::open(self.0.to_str().unwrap()).unwrap()
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn stable_lock_serializes_operations_without_locking_data_files() {
        let temp = TestDirectory::new();
        let id = "b".repeat(64);
        let store = IntentStore::lock(temp.protected(), &id).unwrap();
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
        let original = store::identity(&store.lock).unwrap();
        store
            .directory
            .publish(&store.seal, b"seal", || Ok(()))
            .unwrap();
        store
            .directory
            .publish(&store.assignment, b"assignment", || Ok(()))
            .unwrap();
        assert!(IntentStore::lock(temp.protected(), &id).is_err());
        assert!(
            store
                .directory
                .publish(&store.assignment, b"different", || Ok(()))
                .is_err()
        );
        assert_eq!(
            fs::read(temp.0.join(&store.assignment)).unwrap(),
            b"assignment"
        );
        drop(store);
        let reopened = IntentStore::lock(temp.protected(), &id).unwrap();
        assert_eq!(store::identity(&reopened.lock).unwrap(), original);
        fs::remove_file(temp.0.join(&reopened.lock_name)).unwrap();
        let _replacement = IntentStore::lock(temp.protected(), &id).unwrap();
        assert!(reopened.recheck_lock().is_err());
    }

    #[test]
    fn staging_preserves_bytes_and_checks_transient_conflicts() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        let path = temp.0.join(format!("{id}.json"));
        let bytes = b"{ }\n";
        stage_transient(&directory, &id, bytes, || Ok(())).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        stage_transient(&directory, &id, bytes, || {
            let competing = directory.private(&format!("{id}.json"), OFlags::RDONLY)?;
            assert!(competing.try_lock().is_err());
            Ok(())
        })
        .unwrap();

        stage_transient(&directory, &id, bytes, || Ok(())).unwrap();
        assert!(stage_transient(&directory, &id, b"{}", || Ok(())).is_err());
        let lock = directory
            .private(&format!("{id}.json"), OFlags::RDONLY)
            .unwrap();
        lock.try_lock().unwrap();
        assert!(stage_transient(&directory, &id, bytes, || Ok(())).is_err());
        drop(lock);
        for name in [
            format!("{id}.armed"),
            format!("{id}.created"),
            format!(".{id}.json.pending"),
        ] {
            let conflict = temp.0.join(name);
            symlink("missing", &conflict).unwrap();
            assert!(stage_transient(&directory, &id, bytes, || Ok(())).is_err());
            fs::remove_file(conflict).unwrap();
        }
        let alias = temp.0.join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(stage_transient(&directory, &id, bytes, || Ok(())).is_err());
        fs::remove_file(alias).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(stage_transient(&directory, &id, bytes, || Ok(())).is_err());
        fs::remove_file(&path).unwrap();
        symlink("missing", &path).unwrap();
        assert!(stage_transient(&directory, &id, bytes, || Ok(())).is_err());
    }

    #[test]
    fn staging_refuses_stale_inputs_and_concurrent_publication() {
        let temp = TestDirectory::new();
        let directory = temp.protected();
        let id = "b".repeat(64);
        let path = temp.0.join(format!("{id}.json"));
        assert!(stage_transient(&directory, &id, b"exact", || Err(Error::Restore)).is_err());
        assert!(!path.exists());
        let pending = temp.0.join(format!(".{id}.json.pending"));
        assert_eq!(fs::read(&pending).unwrap(), b"exact");
        assert!(stage_transient(&directory, &id, b"exact", || Ok(())).is_err());
        fs::remove_file(pending).unwrap();
        assert!(
            stage_transient(&directory, &id, b"exact", || {
                fs::write(&path, b"concurrent")?;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"concurrent");
    }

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
    fn assignment_digest_covers_raw_bytes() {
        let id = "b".repeat(64);
        let bytes = json!({
            "engine": "docker",
            "container_id": id,
            "image_id": id,
            "target": {"kind": "container", "id": id},
            "network": "bridge1",
            "nonce": vec![0; 16],
            "generation": 1,
            "rule": {"mode": "block", "sites": []},
        })
        .to_string();
        let (plan, digest) = store::parse_assignment(&id, bytes.as_bytes()).unwrap();
        let changed = format!("{bytes} ");
        let (same, different_digest) = store::parse_assignment(&id, changed.as_bytes()).unwrap();
        assert_eq!(same.container_id, plan.container_id);
        assert_ne!(
            Intent::new(&same, different_digest, [2; 32], VERSION),
            Intent::new(&plan, digest, [2; 32], VERSION)
        );
    }

    #[test]
    fn exact_assignment_and_metadata_are_required() {
        let plan = fixture(Engine::Docker);
        let intent = Intent::new(&plan, [1; 32], [2; 32], VERSION);
        let bytes = serde_json::to_vec(&intent).unwrap();
        assert_eq!(serde_json::from_slice::<Intent>(&bytes).unwrap(), intent);
        assert_ne!(Intent::new(&plan, [4; 32], [2; 32], VERSION), intent);
        assert_ne!(Intent::new(&plan, [1; 32], [4; 32], VERSION), intent);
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
        assert_ne!(Intent::new(&changed, [1; 32], [2; 32], VERSION), intent);
        changed.generation -= 1;
        changed.target.id = "e".repeat(64);
        assert_ne!(Intent::new(&changed, [1; 32], [2; 32], VERSION), intent);
        changed.target = intent.target.clone();
        changed.nonce = [9; 16];
        assert_ne!(Intent::new(&changed, [1; 32], [2; 32], VERSION), intent);
    }

    #[test]
    fn docker_26_fingerprint_normalizes_only_measured_exit_metadata() {
        let plan = fixture(Engine::Docker);
        let (mut before, mut info, networks) = metadata(&plan);
        let bridge = networks[0]["Id"].clone();
        let short = &plan.container_id[..12];
        info["ServerVersion"] = json!("26.1.5+dfsg1");
        info["OomKillDisable"] = json!(false);
        before["HostConfig"]["OomKillDisable"] = json!(false);
        before["Config"]["Hostname"] = json!(short);
        before["State"]["Status"] = json!("created");
        before["NetworkSettings"]["Networks"][&plan.network] =
            json!({"NetworkID":"", "Aliases":null, "DNSNames":null});
        let mut after = before.clone();
        after["State"]["Status"] = json!("exited");
        after["HostConfig"]["OomKillDisable"] = Value::Null;
        after["NetworkSettings"]["Networks"][&plan.network]["NetworkID"] = bridge;
        after["NetworkSettings"]["Networks"][&plan.network]["DNSNames"] = json!(["known", short]);

        let stable = |container: &Value, info: &Value| {
            fingerprint(&plan, container, info, &networks, STABLE_DOCKER_26)
        };
        assert_eq!(
            stable(&before, &info).unwrap(),
            stable(&after, &info).unwrap()
        );
        assert_ne!(
            fingerprint(&plan, &before, &info, &networks, VERSION).unwrap(),
            fingerprint(&plan, &after, &info, &networks, VERSION).unwrap()
        );
        for (path, value) in [
            ("/HostConfig/OomKillDisable", json!(true)),
            ("/HostConfig/OomKillDisable", json!(false)),
            ("/State/Status", json!("created")),
            ("/NetworkSettings/Networks/bridge1/NetworkID", json!("")),
            ("/NetworkSettings/Networks/bridge1/DNSNames", Value::Null),
            (
                "/NetworkSettings/Networks/bridge1/DNSNames",
                json!(["unapproved"]),
            ),
            (
                "/NetworkSettings/Networks/bridge1/NetworkID",
                json!("a".repeat(64)),
            ),
            (
                "/NetworkSettings/Networks/bridge1/Aliases",
                json!(["unapproved"]),
            ),
        ] {
            let mut changed = after.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(stable(&changed, &info).is_err(), "{path}");
        }
        let mut different = after.clone();
        different["HostConfig"]["RestartPolicy"]["Name"] = json!("always");
        assert_ne!(
            stable(&different, &info).unwrap(),
            stable(&after, &info).unwrap()
        );
        info["OomKillDisable"] = json!(true);
        assert!(stable(&after, &info).is_err());
    }

    #[test]
    fn fingerprints_name_config_engine_and_bridge_without_live_counters() {
        let plan = fixture(Engine::Docker);
        let (container, info, networks) = metadata(&plan);
        let baseline = fingerprint(&plan, &container, &info, &networks, VERSION).unwrap();
        let mut changed = container.clone();
        changed["Name"] = json!("/renamed");
        assert_ne!(
            fingerprint(&plan, &changed, &info, &networks, VERSION).unwrap(),
            baseline
        );
        changed = container.clone();
        changed["Config"]["Env"] = json!(["TOKEN=other"]);
        assert_ne!(
            fingerprint(&plan, &changed, &info, &networks, VERSION).unwrap(),
            baseline
        );

        let mut changed_info = info.clone();
        changed_info["ID"] = json!("different-engine-id");
        assert_ne!(
            fingerprint(&plan, &container, &changed_info, &networks, VERSION).unwrap(),
            baseline
        );
        changed_info = info.clone();
        changed_info["Runtimes"]["palladium"]["path"] = json!("/usr/sbin/runc");
        assert!(fingerprint(&plan, &container, &changed_info, &networks, VERSION).is_err());

        let mut changed_bridge = networks.clone();
        changed_bridge[0]["Id"] = json!("e".repeat(64));
        assert!(fingerprint(&plan, &container, &info, &changed_bridge, VERSION).is_err());
        changed = container.clone();
        changed["NetworkSettings"]["Networks"][&plan.network]["NetworkID"] = json!("e".repeat(64));
        assert_ne!(
            fingerprint(&plan, &changed, &info, &changed_bridge, VERSION).unwrap(),
            baseline
        );

        changed_bridge = networks.clone();
        changed_bridge[0]["Containers"]["other"] = json!({"Name":"unrelated"});
        changed_info = info.clone();
        changed_info["ContainersRunning"] = json!(42);
        assert_eq!(
            fingerprint(&plan, &container, &changed_info, &changed_bridge, VERSION).unwrap(),
            baseline
        );
    }
}
