//! Evidence from the trusted host acquisition process for an inhibited create.
use palladium_firewall::image_repository::ImageRepository;
use palladium_firewall_inventory::PodmanApproval;
use serde::Deserialize;

use crate::linux::Error;
use crate::linux::managed::podman::sources::Held;
use crate::linux::managed::{PLANS, require};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    #[serde(rename = "repository")]
    _repository: ImageRepository,
    owner_uid: u32,
    instance: String,
    image_id: String,
    manifest_digest: String,
    approval_sha256: [u8; 32],
}

impl Record {
    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        require(bytes.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{'))?;
        serde_json::from_slice(bytes).map_err(|_| Error::Approval)
    }

    fn verify(
        &self,
        uid: u32,
        instance: &str,
        approval: [u8; 32],
        image: (&str, &str),
    ) -> Result<(), Error> {
        require(
            self.version == 1
                && self.owner_uid == uid
                && self.instance == instance
                && self.approval_sha256 == approval
                && (self.image_id.as_str(), self.manifest_digest.as_str()) == image,
        )
    }
}

pub(super) struct Acquisition(Held);

impl Acquisition {
    pub(super) fn pin(
        uid: u32,
        instance: &str,
        digest: [u8; 32],
        approval: &PodmanApproval,
    ) -> Result<Self, Error> {
        let held = Held::pin(format!("{PLANS}/{uid}.podman-acquisition.json"), 4096)?;
        require(held.digest() == digest)?;
        let record = Record::parse(held.bytes())?;
        record.verify(
            uid,
            instance,
            approval.fingerprint(),
            approval.image_identity(),
        )?;
        Ok(Self(held))
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        self.0.check()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn acquisition_requires_an_exact_versioned_object_and_live_identity() {
        let image = "a".repeat(64);
        let manifest = format!("sha256:{}", "b".repeat(64));
        let record = json!({
            "version": 1, "repository": "docker.io/atb00ker/palladium", "owner_uid": 1141,
            "instance": "owner", "image_id": image, "manifest_digest": manifest,
            "approval_sha256": vec![3u8; 32],
        });
        let parsed = Record::parse(record.to_string().as_bytes()).unwrap();
        assert!(
            parsed
                .verify(1141, "owner", [3; 32], (&image, &manifest))
                .is_ok()
        );
        for (uid, name, approval, id, digest) in [
            (1142, "owner", [3; 32], image.as_str(), manifest.as_str()),
            (1141, "other", [3; 32], &image, &manifest),
            (1141, "owner", [4; 32], &image, &manifest),
            (1141, "owner", [3; 32], "", &manifest),
            (1141, "owner", [3; 32], &image, ""),
        ] {
            assert!(parsed.verify(uid, name, approval, (id, digest)).is_err());
        }
        let sequence = json!([
            1,
            "docker.io/atb00ker/palladium",
            1141,
            "owner",
            image,
            manifest,
            vec![3u8; 32]
        ]);
        assert!(Record::parse(sequence.to_string().as_bytes()).is_err());
        let mut invalid = record;
        invalid["repository"] = json!("atb00ker/palladium:latest");
        assert!(Record::parse(invalid.to_string().as_bytes()).is_err());
    }
}
