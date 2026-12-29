use std::fs;
use std::os::unix::fs::MetadataExt;

use rustix::fs::OFlags;
use serde_json::Value;

use crate::linux::{Engine, Error, Plan, runtime, store};

impl Plan {
    pub(crate) fn placement(&self, bundle: &Value) -> Result<[u64; 3], Error> {
        let id = &self.container_id;
        let runtime = self.engine.path();
        let state = match self.engine {
            Engine::Docker => {
                runtime::inspect(runtime, &["--root", runtime::DOCKER_ROOT, "state", id])?
            }
            Engine::Podman => runtime::inspect(runtime, &["state", id])?,
        };
        let identity = self
            .expected(&self.slice(), &self.bundle())
            .placement(&state)?;
        if self.engine == Engine::Podman {
            let path = bundle["linux"]["namespaces"]
                .as_array()
                .and_then(|entries| entries.iter().find(|row| row["type"] == "network"))
                .and_then(|row| row["path"].as_str())
                .ok_or(Error::Placement)?;
            let expected = store::open(path, OFlags::PATH)?.metadata()?;
            let actual = fs::metadata(format!("/proc/{}/ns/net", identity[0]))?;
            if (expected.dev(), expected.ino()) != (actual.dev(), actual.ino()) {
                return Err(Error::Placement);
            }
        }
        Ok(identity)
    }
}
