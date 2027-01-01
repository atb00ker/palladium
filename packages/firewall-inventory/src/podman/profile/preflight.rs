//! Before a container ID exists, require a root-supplied read-only approval
//! and the conventional owner endpoint with no configured or observed rows.
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileExt, MetadataExt};

use rustix::fs::{OFlags, fcntl_getfl};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::full_id;
use crate::digest;
use crate::endpoint::{SocketIdentity, socket_identity};
use crate::podman::Named;
use crate::podman::profile::{MAX_REQUEST, Setup, require};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    setup: Named<Setup>,
    image_digest: String,
    image_config_digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Image {
    id: String,
    os: String,
    architecture: String,
    digest: String,
    config: Named<ImageConfig>,
    labels: (),
}

// Only the measured local image profile. Values never leave the verifier.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ImageConfig {
    cmd: [String; 1],
    env: [String; 5],
    working_dir: String,
}

impl Request {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let Named(request): Named<Self> = serde_json::from_slice(bytes)?;
        request.setup.0.validate()?;
        require(
            request.version == 1
                && request
                    .image_digest
                    .strip_prefix("sha256:")
                    .is_some_and(full_id)
                && full_id(&request.image_config_digest),
        )?;
        Ok(request)
    }

    fn image(&self, bytes: &[u8]) -> io::Result<()> {
        let Named(image): Named<Image> = serde_json::from_slice(bytes)?;
        let raw: Value = serde_json::from_slice(bytes)?;
        let () = image.labels;
        require(
            image.id == self.setup.0.image_id
                && image.os == "linux"
                && image.architecture == "amd64"
                && image.digest == self.image_digest
                && digest(&image.config.0)? == self.image_config_digest
                && ["ID", "Entrypoint", "Healthcheck", "HealthCheck", "Volumes"]
                    .iter()
                    .all(|key| raw.get(key).is_none()),
        )
    }
}

pub(super) fn empty(bytes: &[u8]) -> io::Result<()> {
    let []: [(); 0] = serde_json::from_slice(bytes)?;
    Ok(())
}

pub struct Approval {
    file: File,
    original: SocketIdentity,
    bytes: Vec<u8>,
    request: Request,
}

impl Approval {
    pub fn read(input: impl AsFd) -> io::Result<Self> {
        let file = File::from(input.as_fd().try_clone_to_owned()?);
        let meta = file.metadata()?;
        require(
            meta.is_file()
                && meta.uid() == 0
                && meta.gid() == 0
                && meta.mode() & 0o7777 == 0o600
                && meta.nlink() == 1
                && fcntl_getfl(&file)? & OFlags::ACCMODE == OFlags::RDONLY,
        )?;
        let length = usize::try_from(meta.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        require((1..=MAX_REQUEST).contains(&length))?;
        let mut bytes = vec![0; length];
        file.read_exact_at(&mut bytes, 0)?;
        let request = Request::parse(&bytes)?;
        let approval = Self {
            file,
            original: socket_identity(&meta),
            bytes,
            request,
        };
        approval.check()?;
        Ok(approval)
    }

    #[cfg(feature = "research-podman-create")]
    pub fn fingerprint(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(&self.bytes).into()
    }

    /// Compare image identity from the historical approval bound to the original plan.
    /// The historical descriptors describe a different boot and grant no current custody.
    #[cfg(feature = "research-podman-create")]
    pub fn check_historical_image(
        &self,
        bytes: &[u8],
        original_sha256: [u8; 32],
    ) -> io::Result<()> {
        use sha2::{Digest, Sha256};
        require(
            (1..=MAX_REQUEST).contains(&bytes.len())
                && <[u8; 32]>::from(Sha256::digest(bytes)) == original_sha256,
        )?;
        let original = Request::parse(bytes)?;
        require(
            original.setup.0.image_id == self.request.setup.0.image_id
                && original.image_digest == self.request.image_digest
                && original.image_config_digest == self.request.image_config_digest,
        )
    }

    #[cfg(feature = "research-podman-create")]
    pub fn image_identity(&self) -> (&str, &str) {
        (&self.request.setup.0.image_id, &self.request.image_digest)
    }

    pub fn setup(&self) -> &Setup {
        &self.request.setup.0
    }

    pub(super) fn image(&self, bytes: &[u8]) -> io::Result<()> {
        self.request.image(bytes)
    }

    pub fn check(&self) -> io::Result<()> {
        let mut current = vec![0; self.bytes.len()];
        self.file.read_exact_at(&mut current, 0)?;
        let meta = self.file.metadata()?;
        require(
            meta.nlink() == 1
                && socket_identity(&meta) == self.original
                && usize::try_from(meta.len()) == Ok(current.len())
                && current == self.bytes,
        )
    }
}

#[cfg(test)]
mod tests;
