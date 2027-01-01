//! Bind host-staged origin evidence to the exact OCI image approval.
use std::{fs, io};

use palladium_firewall::image_origin::{MAX_DOCUMENT_BYTES, verify_documents};
use palladium_firewall::image_repository::ImageRepository;
use palladium_firewall_inventory::PodmanApproval;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::linux::managed::PLANS;
use crate::linux::managed::podman::sources::Held;
use crate::linux::{Error, managed::require};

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
        require(
            authority
                .bytes()
                .iter()
                .find(|byte| !byte.is_ascii_whitespace())
                == Some(&b'{'),
        )?;
        let origin: Authority =
            serde_json::from_slice(authority.bytes()).map_err(|_| Error::ImageProvenance)?;
        origin.verify(repository, profile.fingerprint())?;
        let manifest_bytes = Held::pin(manifest_path, MAX_DOCUMENT_BYTES)?;
        let config_bytes = Held::pin(config_path, MAX_DOCUMENT_BYTES)?;
        let (image_id, manifest_digest) = profile.image_identity();
        if !verify_documents(
            manifest_bytes.bytes(),
            config_bytes.bytes(),
            manifest_digest,
            image_id,
            |bytes| Sha256::digest(bytes).into(),
        ) {
            return Err(Error::ImageProvenance);
        }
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

    use std::fmt::Write;

    fn hash(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn digest(bytes: &[u8]) -> String {
        let mut result = String::from("sha256:");
        for byte in hash(bytes) {
            let _ = write!(result, "{byte:02x}");
        }
        result
    }

    fn document(bytes: &[u8]) -> serde_json::Value {
        json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": digest(bytes),
                "size": bytes.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest(b"layer"),
                "size": 10
            }],
        })
    }

    #[test]
    fn verifies_exact_oci_manifest_and_config() {
        let bytes = br#"{"os":"linux","architecture":"amd64"}"#;
        let image = digest(bytes);
        let id = image.strip_prefix("sha256:").unwrap();
        let mut document = document(bytes);
        let raw = document.to_string().into_bytes();
        let expected = digest(&raw);
        assert!(verify_documents(&raw, bytes, &expected, id, hash));
        assert!(!verify_documents(
            &raw,
            &bytes[..bytes.len() - 1],
            &expected,
            id,
            hash
        ));
        assert!(!verify_documents(&raw, bytes, &image, id, hash));
        assert!(!verify_documents(
            &raw,
            bytes,
            &expected,
            &"0".repeat(64),
            hash
        ));
        document["layers"][0]["urls"] = json!(["https://registry.example/layer"]);
        let external = document.to_string().into_bytes();
        assert!(!verify_documents(
            &external,
            bytes,
            &digest(&external),
            id,
            hash
        ));
    }

    #[test]
    fn rejects_unapproved_platform() {
        let bytes = br#"{"os":"linux","architecture":"arm64"}"#;
        let manifest = document(bytes).to_string().into_bytes();
        let image = digest(bytes);
        assert!(!verify_documents(
            &manifest,
            bytes,
            &digest(&manifest),
            image.strip_prefix("sha256:").unwrap(),
            hash
        ));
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
