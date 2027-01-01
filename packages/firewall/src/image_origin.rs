//! Validate the exact OCI image documents supplied by a trusted acquisition process.
use std::fmt::Write;

use serde::Deserialize;

use crate::image_repository::full_id;

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const MAX_LAYERS: u64 = 64 * 1024 * 1024;
pub const MAX_DOCUMENT_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    urls: Option<Vec<String>>,
}

impl Descriptor {
    fn external(&self) -> bool {
        self.urls.is_some()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u8,
    media_type: String,
    config: Descriptor,
    layers: Vec<Descriptor>,
    subject: Option<Descriptor>,
    artifact_type: Option<String>,
}

#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
}

fn sha256(value: &str) -> Option<&str> {
    value.strip_prefix("sha256:").filter(|value| full_id(value))
}

fn verified(bytes: &[u8], expected: &str, hash: &impl Fn(&[u8]) -> [u8; 32]) -> bool {
    let Some(expected) = sha256(expected) else {
        return false;
    };
    let mut actual = String::with_capacity(64);
    for byte in hash(bytes) {
        let _ = write!(actual, "{byte:02x}");
    }
    actual == expected
}

fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

fn manifest(bytes: &[u8], image: &str) -> Option<Descriptor> {
    let manifest: Manifest = object(bytes)?;
    if manifest.schema_version != 2
        || manifest.media_type != MANIFEST
        || manifest.subject.is_some()
        || manifest.artifact_type.is_some()
        || manifest.config.media_type != CONFIG
        || sha256(&manifest.config.digest) != Some(image)
        || manifest.config.external()
        || !(1..=MAX_DOCUMENT_BYTES).contains(&manifest.config.size)
        || !(1..=8).contains(&manifest.layers.len())
    {
        return None;
    }
    let mut remaining = MAX_LAYERS;
    for layer in manifest.layers {
        if !matches!(
            layer.media_type.as_str(),
            "application/vnd.oci.image.layer.v1.tar"
                | "application/vnd.oci.image.layer.v1.tar+gzip"
        ) || layer.external()
            || sha256(&layer.digest).is_none()
            || !(1..=remaining).contains(&layer.size)
        {
            return None;
        }
        remaining -= layer.size;
    }
    Some(manifest.config)
}

/// Check the exact raw digests, selected Linux/amd64 config and single OCI manifest.
pub fn verify_documents(
    manifest_bytes: &[u8],
    config_bytes: &[u8],
    expected_manifest: &str,
    expected_image: &str,
    sha256: impl Fn(&[u8]) -> [u8; 32],
) -> bool {
    if manifest_bytes.len() as u64 > MAX_DOCUMENT_BYTES
        || !verified(manifest_bytes, expected_manifest, &sha256)
    {
        return false;
    }
    let Some(descriptor) = manifest(manifest_bytes, expected_image) else {
        return false;
    };
    config_bytes.len() as u64 == descriptor.size
        && verified(config_bytes, &descriptor.digest, &sha256)
        && object::<Platform>(config_bytes)
            .is_some_and(|platform| platform.os == "linux" && platform.architecture == "amd64")
}
