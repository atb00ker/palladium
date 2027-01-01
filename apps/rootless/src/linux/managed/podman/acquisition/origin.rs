//! Bind host-staged origin evidence to the exact OCI image approval.
use std::fmt::Write;
use std::{fs, io};

use palladium_firewall::image_repository::ImageRepository;
use palladium_firewall_inventory::PodmanApproval;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::linux::managed::PLANS;
use crate::linux::managed::podman::sources::Held;
use crate::linux::{Error, full_id};

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const MAX_DOCUMENT: u64 = 1024 * 1024;
const MAX_LAYERS: u64 = 64 * 1024 * 1024;

fn paths(uid: u32) -> [String; 3] {
    ["origin", "origin-manifest", "origin-config"]
        .map(|kind| format!("{PLANS}/{uid}.podman-{kind}.json"))
}

pub(super) fn require_absent(uid: u32) -> Result<(), Error> {
    for path in paths(uid) {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(Error::Approval),
        }
    }
    Ok(())
}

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

fn verified(bytes: &[u8], expected: &str) -> bool {
    sha256(expected).is_some_and(|expected| digest_text(bytes) == expected)
}

fn digest_text(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Error::ImageProvenance);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::ImageProvenance)
}

fn manifest(bytes: &[u8], expected: &str, image: &str) -> Result<Descriptor, Error> {
    if !verified(bytes, expected) {
        return Err(Error::ImageProvenance);
    }
    let manifest: Manifest = object(bytes)?;
    if manifest.schema_version != 2
        || manifest.media_type != MANIFEST
        || manifest.subject.is_some()
        || manifest.artifact_type.is_some()
        || manifest.config.media_type != CONFIG
        || sha256(&manifest.config.digest) != Some(image)
        || manifest.config.external()
        || !(1..=MAX_DOCUMENT).contains(&manifest.config.size)
        || !(1..=8).contains(&manifest.layers.len())
    {
        return Err(Error::ImageProvenance);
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
            return Err(Error::ImageProvenance);
        }
        remaining -= layer.size;
    }
    Ok(manifest.config)
}

fn config(bytes: &[u8], descriptor: &Descriptor) -> Result<(), Error> {
    if bytes.len() as u64 != descriptor.size || !verified(bytes, &descriptor.digest) {
        return Err(Error::ImageProvenance);
    }
    let platform: Platform = object(bytes)?;
    if platform.os == "linux" && platform.architecture == "amd64" {
        Ok(())
    } else {
        Err(Error::ImageProvenance)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    version: u8,
    repository: ImageRepository,
    approval_sha256: [u8; 32],
}

impl Authority {
    fn verify(&self, repository: &ImageRepository, approval: [u8; 32]) -> Result<(), Error> {
        if self.version != 1 || self.repository != *repository || self.approval_sha256 != approval {
            return Err(Error::ImageProvenance);
        }
        Ok(())
    }
}

pub(super) struct Evidence {
    authority: Held,
    manifest: Held,
    config: Held,
}

impl Evidence {
    pub(super) fn pin(
        uid: u32,
        repository: &ImageRepository,
        profile: &PodmanApproval,
    ) -> Result<Self, Error> {
        let [authority, manifest_path, config_path] = paths(uid);
        let authority = Held::pin(authority, 4096)?;
        let origin: Authority = object(authority.bytes())?;
        origin.verify(repository, profile.fingerprint())?;
        let manifest_bytes = Held::pin(manifest_path, MAX_DOCUMENT)?;
        let config_bytes = Held::pin(config_path, MAX_DOCUMENT)?;
        let (image_id, manifest_digest) = profile.image_identity();
        let descriptor = manifest(manifest_bytes.bytes(), manifest_digest, image_id)?;
        config(config_bytes.bytes(), &descriptor)?;
        let evidence = Self {
            authority,
            manifest: manifest_bytes,
            config: config_bytes,
        };
        evidence.check()?;
        Ok(evidence)
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        self.authority.check()?;
        self.manifest.check()?;
        self.config.check()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    fn digest(bytes: &[u8]) -> String {
        format!("sha256:{}", digest_text(bytes))
    }

    #[test]
    fn verifies_exact_oci_manifest_and_config() {
        let bytes = br#"{"os":"linux","architecture":"amd64"}"#;
        let image = digest(bytes);
        let descriptor = json!({"mediaType": CONFIG, "digest": image, "size": bytes.len()});
        let mut document = json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": descriptor,
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest(b"layer"),
                "size": 10
            }]
        });
        let raw = document.to_string().into_bytes();
        let expected = digest(&raw);
        let id = sha256(&image).unwrap();
        let descriptor = manifest(&raw, &expected, id).unwrap();
        assert!(config(bytes, &descriptor).is_ok());
        assert!(config(br#"{"os":"linux","architecture":"arm64"}"#, &descriptor).is_err());
        assert!(manifest(&raw, &image, id).is_err());
        assert!(manifest(&raw, &expected, &"0".repeat(64)).is_err());
        document["layers"][0]["urls"] = json!(["https://registry.example/layer"]);
        let external = document.to_string().into_bytes();
        assert!(manifest(&external, &digest(&external), id).is_err());
    }

    #[test]
    fn rejects_unapproved_platform() {
        let bytes = br#"{"os":"linux","architecture":"arm64"}"#;
        let descriptor = Descriptor {
            media_type: CONFIG.into(),
            digest: digest(bytes),
            size: bytes.len() as u64,
            urls: None,
        };
        assert!(config(bytes, &descriptor).is_err());
    }

    #[test]
    fn refuses_other_repository_or_approval() {
        let key = ImageRepository::try_from("registry.example/team/image".to_owned()).unwrap();
        let other = ImageRepository::try_from("registry.example/team/other".to_owned()).unwrap();
        let evidence = Authority {
            version: 1,
            repository: key.clone(),
            approval_sha256: [1; 32],
        };
        assert!(evidence.verify(&key, [1; 32]).is_ok());
        assert!(evidence.verify(&other, [1; 32]).is_err());
        assert!(evidence.verify(&key, [2; 32]).is_err());
    }
}
