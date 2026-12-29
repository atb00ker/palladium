use std::fs;
use std::os::unix::fs::MetadataExt;

use rustix::fs::OFlags;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::linux::{Engine, Error, Plan, store};

fn docker_hook(bundle: &Value, id: &str) -> bool {
    let hooks = &bundle["hooks"];
    if hooks.as_object().is_none_or(|hooks| hooks.len() != 1) {
        return false;
    }
    let Some([hook]) = hooks["prestart"].as_array().map(Vec::as_slice) else {
        return false;
    };
    let Some(path) = hook["path"].as_str() else {
        return false;
    };
    let Some(pid) = path
        .strip_prefix("/proc/")
        .and_then(|path| path.strip_suffix("/exe"))
        .and_then(|pid| pid.parse::<u32>().ok())
    else {
        return false;
    };
    let Some([tool, root, container, key]) = hook["args"].as_array().map(Vec::as_slice) else {
        return false;
    };
    path == format!("/proc/{pid}/exe")
        && fs::read_link(path).is_ok_and(|link| link == std::path::Path::new("/usr/sbin/dockerd"))
        && tool == "libnetwork-setkey"
        && root == "-exec-root=/var/run/docker"
        && container == id
        && key.as_str().is_some_and(|text| {
            text.len() == 12 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        && (hook["env"].is_null() || hook["env"].as_array().is_some_and(Vec::is_empty))
        && fs::read_to_string("/run/docker.pid").is_ok_and(|text| text.trim() == pid.to_string())
}

impl Plan {
    pub(crate) fn expected<'a>(
        &'a self,
        slice: &'a str,
        bundle: &'a str,
    ) -> palladium_firewall_oci::Expected<'a> {
        use palladium_firewall_oci::Engine as Driver;
        palladium_firewall_oci::Expected {
            engine: match self.engine {
                Engine::Docker => Driver::Docker,
                Engine::Podman => Driver::Podman,
            },
            owner_uid: 0,
            container_id: &self.container_id,
            slice,
            bundle,
        }
    }

    pub(crate) fn config(&self) -> Result<(Value, [u8; 32]), Error> {
        let file = store::open(
            &format!("{}/config.json", self.bundle()),
            OFlags::RDONLY | OFlags::NONBLOCK,
        )?;
        let metadata = file.metadata()?;
        if metadata.uid() != 0
            || !metadata.is_file()
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
        {
            return Err(Error::Isolation);
        }
        let bytes = store::read(&file, 2 * 1024 * 1024)?;
        let bundle = serde_json::from_slice(&bytes).map_err(|_| Error::Isolation)?;
        Ok((bundle, Sha256::digest(bytes).into()))
    }

    fn mount(&self, mount: &Value) -> bool {
        let Some(kind) = mount["type"].as_str() else {
            return false;
        };
        let Some(destination) = mount["destination"].as_str() else {
            return false;
        };
        let Some(source) = mount["source"].as_str() else {
            return false;
        };
        match (kind, destination, source) {
            ("proc", "/proc", "proc")
            | ("tmpfs", "/dev", "tmpfs")
            | ("devpts", "/dev/pts", "devpts")
            | ("sysfs", "/sys", "sysfs")
            | ("cgroup", "/sys/fs/cgroup", "cgroup")
            | ("mqueue", "/dev/mqueue", "mqueue")
            | ("tmpfs", "/dev/shm", "shm") => true,
            ("bind", "/etc/resolv.conf" | "/etc/hosts" | "/etc/hostname", _) => {
                let name = destination.trim_start_matches("/etc/");
                let id = &self.container_id;
                source
                    == match self.engine {
                        Engine::Docker => format!("/var/lib/docker/containers/{id}/{name}"),
                        Engine::Podman => format!(
                            "/run/containers/storage/overlay-containers/{id}/userdata/{name}"
                        ),
                    }
            }
            ("bind", "/dev/shm", _) => {
                self.engine == Engine::Podman && source == format!("{}/shm", self.bundle())
            }
            ("bind", "/run/.containerenv", _) => {
                self.engine == Engine::Podman
                    && source
                        == format!(
                            "/run/containers/storage/overlay-containers/{}/userdata/.containerenv",
                            self.container_id
                        )
            }
            _ => false,
        }
    }

    pub(crate) fn isolate(&self, bundle: &Value) -> Result<(), Error> {
        self.expected(&self.slice(), &self.bundle())
            .isolate(bundle)?;
        let hooks = match self.engine {
            Engine::Docker => docker_hook(bundle, &self.container_id),
            Engine::Podman => {
                bundle["hooks"].is_null()
                    || bundle["hooks"]
                        .as_object()
                        .is_some_and(serde_json::Map::is_empty)
            }
        };
        let prefix = match self.engine {
            Engine::Docker => "/var/lib/docker/overlay2/",
            Engine::Podman => "/var/lib/containers/storage/overlay/",
        };
        let root = bundle["root"]["path"]
            .as_str()
            .and_then(|path| path.strip_prefix(prefix))
            .and_then(|path| path.strip_suffix("/merged"));
        if !hooks
            || !root.is_some_and(crate::linux::full_id)
            || bundle["mounts"]
                .as_array()
                .is_none_or(|mounts| mounts.iter().any(|item| !self.mount(item)))
            || std::env::var_os("LISTEN_FDS").is_some()
        {
            return Err(Error::Isolation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::fixture;
    use serde_json::json;

    #[test]
    fn accepts_only_known_runtime_mounts() {
        for engine in [Engine::Podman, Engine::Docker] {
            let plan = fixture(engine);
            assert!(plan.mount(&json!({"type":"proc","destination":"/proc","source":"proc"})));
            for source in [
                "/run/docker.sock",
                "/run/podman/podman.sock",
                "/etc/resolv.conf",
            ] {
                assert!(!plan.mount(
                    &json!({"type":"bind","destination":"/etc/resolv.conf","source":source})
                ));
            }
        }
    }
}
