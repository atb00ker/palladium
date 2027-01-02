pub(super) mod membership;

use std::fs;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::linux::peer::{self, Peer, identity};
use crate::linux::protocol::State;
use crate::linux::runtime::Runtime;
use crate::linux::store::{DockerEndpoint, Plan, Prepared, read};
use crate::linux::{Engine, Error, full_id};

impl Plan {
    pub(crate) fn runtime(&self) -> Runtime<'_> {
        Runtime {
            engine: self.engine,
            uid: self.owner_uid,
            home: &self.home,
            id: &self.container_id,
        }
    }

    fn expected<'a>(
        &'a self,
        slice: &'a str,
        bundle: &'a str,
    ) -> palladium_firewall_oci::Expected<'a> {
        palladium_firewall_oci::Expected {
            engine: match self.engine {
                Engine::Docker => palladium_firewall_oci::Engine::Docker,
                Engine::Podman => palladium_firewall_oci::Engine::Podman,
            },
            owner_uid: self.owner_uid,
            container_id: &self.container_id,
            slice,
            bundle,
        }
    }

    pub(crate) fn config(
        &self,
        peer: &Peer,
        bundle: &str,
        endpoint: Option<&DockerEndpoint>,
    ) -> Result<(Value, [u8; 32]), Error> {
        self.checked_config(peer, bundle, endpoint, |expected, document| {
            expected.isolate(document)
        })
    }

    #[cfg(any(test, all(feature = "research-podman-create", debug_assertions)))]
    pub(super) fn reserved_config(
        &self,
        peer: &Peer,
        bundle: &str,
    ) -> Result<(Value, [u8; 32]), Error> {
        self.checked_config(peer, bundle, None, |expected, document| {
            expected.isolate_reserved(document, self.nonce)
        })
    }

    fn checked_config(
        &self,
        peer: &Peer,
        bundle: &str,
        endpoint: Option<&DockerEndpoint>,
        isolate: impl FnOnce(
            &palladium_firewall_oci::Expected<'_>,
            &Value,
        ) -> Result<(), palladium_firewall_oci::Error>,
    ) -> Result<(Value, [u8; 32]), Error> {
        const MAX_SPEC: u64 = 2 * 1024 * 1024;
        if !self.runtime().accepts_bundle(bundle) {
            return Err(Error::Isolation);
        }
        let host_runtime = peer::trusted(self.engine.path())?;
        let peer_runtime = peer
            .file(self.engine.path(), OFlags::PATH)
            .map_err(|error| error.resource("OCI runtime"))?
            .metadata()?;
        if !host_runtime.is_file() || identity(&host_runtime) != identity(&peer_runtime) {
            return Err(Error::Isolation);
        }
        let file = peer
            .file(
                &format!("{bundle}/config.json"),
                OFlags::RDONLY | OFlags::NONBLOCK,
            )
            .map_err(|error| error.resource("OCI configuration"))?;
        if !file.metadata()?.is_file() {
            return Err(Error::Isolation);
        }
        let bytes = read(&file, MAX_SPEC)?;
        let document = serde_json::from_slice(&bytes).map_err(|_| Error::Isolation)?;
        isolate(&self.expected(&self.slice(), bundle), &document)?;
        self.config_paths(peer, bundle, &document, endpoint)?;
        Ok((document, Sha256::digest(bytes).into()))
    }

    fn config_paths(
        &self,
        peer: &Peer,
        bundle: &str,
        document: &Value,
        endpoint: Option<&DockerEndpoint>,
    ) -> Result<(), Error> {
        let root = document["root"]["path"].as_str().ok_or(Error::Isolation)?;
        let runtime = self.runtime();
        let root = match self.engine {
            Engine::Docker if root == "rootfs" => format!("{bundle}/rootfs"),
            Engine::Docker
                if root
                    .strip_prefix(&format!("{}/.local/share/docker/overlay2/", self.home))
                    .and_then(|path| path.strip_suffix("/merged"))
                    .is_some_and(full_id) =>
            {
                root.to_owned()
            }
            Engine::Podman
                if root
                    .strip_prefix(&format!(
                        "{}/.local/share/containers/storage/overlay/",
                        self.home
                    ))
                    .and_then(|path| path.strip_suffix("/merged"))
                    .is_some_and(full_id) =>
            {
                root.to_owned()
            }
            _ => return Err(Error::Isolation),
        };
        peer.file(&root, OFlags::PATH | OFlags::DIRECTORY)
            .map_err(|error| error.resource("workload root filesystem"))?;
        let linux = &document["linux"];
        if !linux["uidMappings"].is_null()
            || !linux["gidMappings"].is_null()
            || linux["rootfsPropagation"]
                .as_str()
                .is_some_and(|mode| !matches!(mode, "private" | "rprivate"))
            || !empty_hooks(&document["hooks"], &runtime, endpoint)
        {
            return Err(Error::Isolation);
        }
        let mounts = document["mounts"]
            .as_array()
            .filter(|mounts| mounts.len() <= 16)
            .ok_or(Error::Isolation)?;
        let mut destinations = std::collections::BTreeSet::new();
        for mount in mounts {
            let destination = mount["destination"].as_str().ok_or(Error::Isolation)?;
            if !destinations.insert(destination) {
                return Err(Error::Isolation);
            }
            let source = mount["source"].as_str().ok_or(Error::Isolation)?;
            let options = mount["options"].as_array().ok_or(Error::Isolation)?;
            if options.iter().any(|option| {
                option.as_str().is_none_or(|option| {
                    matches!(option, "shared" | "rshared" | "slave" | "rslave")
                })
            }) {
                return Err(Error::Isolation);
            }
            validate_mount(
                &runtime,
                peer,
                bundle,
                destination,
                source,
                mount["type"].as_str(),
                options,
            )?;
        }
        Ok(())
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(crate) fn verify_retained_podman_init(
        &self,
        tuple: [u64; 3],
        reservation: Option<crate::linux::peer::Identity>,
    ) -> Result<rustix::fd::OwnedFd, Error> {
        if self.engine != Engine::Podman {
            return Err(Error::Placement("managed init engine"));
        }
        let pid = u32::try_from(tuple[0]).map_err(|_| Error::Placement("managed init PID"))?;
        let handle = i32::try_from(pid)
            .ok()
            .filter(|raw| *raw > 1)
            .and_then(Pid::from_raw)
            .ok_or(Error::Placement("managed init PID"))?;
        let pidfd = pidfd_open(handle, PidfdFlags::empty())?;
        let bundle = self.runtime().bundle();
        let slice = self.slice();
        let expected = self.expected(&slice, &bundle);
        if expected.verify_init_placement(pid)? != tuple {
            return Err(Error::Placement("managed init process"));
        }
        let netns = identity(&fs::metadata(format!("/proc/{pid}/ns/net"))?);
        if reservation.is_some_and(|identity| identity != netns) {
            return Err(Error::Placement("managed retained network namespace"));
        }
        let userns = identity(&fs::metadata(format!("/proc/{pid}/ns/user"))?);
        if reservation.is_some() {
            membership::verify_reserved(netns, Some(pid))?;
        } else {
            membership::verify(self, pid, netns, userns)?;
        }
        let instant = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if expected.verify_init_placement(pid)? != tuple
            || identity(&fs::metadata(format!("/proc/{pid}/ns/net"))?) != netns
            || identity(&fs::metadata(format!("/proc/{pid}/ns/user"))?) != userns
            || poll(&mut [PollFd::new(&pidfd, PollFlags::IN)], Some(&instant))? != 0
        {
            return Err(Error::Placement("managed init process changed"));
        }
        Ok(pidfd)
    }

    pub(crate) fn prepared(
        &self,
        peer: &Peer,
        state: &State,
        document: &Value,
        digest: [u8; 32],
    ) -> Result<Prepared, Error> {
        let path = self.runtime().pidfile(&state.bundle);
        let pidfile = peer
            .file(&path, OFlags::RDONLY | OFlags::NONBLOCK)
            .map_err(|error| error.resource("created init file"))?;
        if !pidfile.metadata()?.is_file() {
            return Err(Error::Placement("init PID file type"));
        }
        let recorded = read(&pidfile, 32)?;
        if std::str::from_utf8(&recorded)
            .ok()
            .and_then(|pid| pid.trim().parse::<u32>().ok())
            != Some(state.pid)
        {
            return Err(Error::Placement("init PID file contents"));
        }
        let pid = i32::try_from(state.pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(Error::Placement("init PID"))?;
        let pidfd = pidfd_open(pid, PidfdFlags::empty())?;
        let slice = self.slice();
        let expected = self.expected(&slice, &state.bundle);
        let runtime_state = state.for_oci()?;
        let process = expected.placement(&runtime_state)?;
        let netns = identity(&fs::metadata(format!("/proc/{pid}/ns/net"))?);
        let userns = peer.namespace("user")?;
        if userns != identity(&fs::metadata(format!("/proc/{pid}/ns/user"))?) {
            return Err(Error::Placement("init user namespace"));
        }
        if netns == peer.namespace("net")? {
            return Err(Error::Placement("shared wrapper network namespace"));
        }
        if self.engine == Engine::Podman {
            let named = document["linux"]["namespaces"]
                .as_array()
                .and_then(|namespaces| namespaces.iter().find(|row| row["type"] == "network"))
                .and_then(|entry| entry["path"].as_str())
                .ok_or(Error::Placement("Podman network namespace path"))?;
            let handle = peer
                .file(named, OFlags::PATH)
                .map_err(|error| error.resource("Podman network namespace"))?;
            if identity(&handle.metadata()?) != netns {
                return Err(Error::Placement("Podman network namespace handle"));
            }
        }
        let executable = membership::verify(self, state.pid, netns, userns)?;
        let instant = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if expected.placement(&runtime_state)? != process
            || identity(&fs::metadata(format!("/proc/{pid}/ns/net"))?) != netns
            || identity(&fs::metadata(format!("/proc/{pid}/ns/user"))?) != userns
            || poll(&mut [PollFd::new(&pidfd, PollFlags::IN)], Some(&instant))? != 0
        {
            return Err(Error::Placement(
                "init identity changed during verification",
            ));
        }
        peer.check()?;
        Ok(Prepared {
            bundle: state.bundle.clone(),
            config: digest,
            process,
            executable,
            netns,
            mountns: peer.namespace("mnt")?,
            userns,
        })
    }
}

fn validate_mount(
    runtime: &Runtime<'_>,
    peer: &Peer,
    bundle: &str,
    destination: &str,
    source: &str,
    kind: Option<&str>,
    options: &[Value],
) -> Result<(), Error> {
    match (kind, destination, source) {
        (Some("proc"), "/proc", "proc")
        | (Some("tmpfs"), "/dev", "tmpfs")
        | (Some("devpts"), "/dev/pts", "devpts")
        | (Some("mqueue"), "/dev/mqueue", "mqueue")
        | (Some("tmpfs"), "/dev/shm", "shm") => Ok(()),
        (Some("cgroup"), "/sys/fs/cgroup", "cgroup") | (Some("sysfs"), "/sys", "sysfs")
            if options.iter().any(|option| option == "ro") =>
        {
            Ok(())
        }
        (
            Some("bind"),
            "/etc/resolv.conf" | "/etc/hosts" | "/etc/hostname" | "/run/.containerenv",
            _,
        ) => {
            let name = destination.rsplit('/').next().ok_or(Error::Isolation)?;
            let expected = match runtime.engine {
                Engine::Docker if name != ".containerenv" => {
                    format!(
                        "{}/.local/share/docker/containers/{}/{name}",
                        runtime.home, runtime.id
                    )
                }
                Engine::Podman => format!(
                    "{}/containers/overlay-containers/{}/userdata/{name}",
                    runtime.user_run(),
                    runtime.id
                ),
                _ => return Err(Error::Isolation),
            };
            if source != expected
                || !peer
                    .file(source, OFlags::PATH)
                    .map_err(|error| error.resource("engine-generated bind source"))?
                    .metadata()?
                    .is_file()
            {
                return Err(Error::Isolation);
            }
            Ok(())
        }
        (Some("bind"), "/dev/shm", _)
            if runtime.engine == Engine::Podman && source == format!("{bundle}/shm") =>
        {
            peer.file(source, OFlags::PATH | OFlags::DIRECTORY)
                .map_err(|error| error.resource("Podman shared-memory source"))?;
            Ok(())
        }
        _ => Err(Error::Isolation),
    }
}

fn empty_hooks(hooks: &Value, runtime: &Runtime<'_>, endpoint: Option<&DockerEndpoint>) -> bool {
    if runtime.engine == Engine::Podman {
        return hooks.is_null() || hooks.as_object().is_some_and(serde_json::Map::is_empty);
    }
    let Some(endpoint) = endpoint else {
        return false;
    };
    let Some([hook]) = hooks["prestart"].as_array().map(Vec::as_slice) else {
        return false;
    };
    let Some([tool, root, id, key]) = hook["args"].as_array().map(Vec::as_slice) else {
        return false;
    };
    hooks.as_object().is_some_and(|hooks| hooks.len() == 1)
        && hook["path"] == format!("/proc/{}/exe", endpoint.pid)
        && tool == "libnetwork-setkey"
        && root == &format!("-exec-root={}/docker", runtime.user_run())
        && id == runtime.id
        && key.as_str().is_some_and(|value| {
            value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        && (hook["env"].is_null() || hook["env"].as_array().is_some_and(Vec::is_empty))
}
