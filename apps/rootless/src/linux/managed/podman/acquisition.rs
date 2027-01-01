//! Evidence from the trusted host acquisition process for an inhibited create.
mod origin;

use std::io;

use palladium_firewall::image_repository::ImageRepository;
use palladium_firewall_guard::Guard;
use palladium_firewall_inventory::PodmanApproval;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::Error;
use crate::linux::managed::barrier::Barrier;
use crate::linux::managed::podman::sources::{Held, Sources};
use crate::linux::managed::{PLANS, require};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    repository: ImageRepository,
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

pub(super) struct Acquisition {
    held: Held,
    pub(super) repository: ImageRepository,
}

impl Acquisition {
    pub(super) fn require_origin_absent(uid: u32) -> Result<(), Error> {
        origin::require_absent(uid)
    }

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
        Ok(Self {
            held,
            repository: record.repository,
        })
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        self.held.check()
    }
}

pub(super) async fn verify(
    sources: &Sources,
    barrier: &Barrier,
    repository: String,
) -> Result<(), Error> {
    require(sources.plan.permits_acquisition() && rustix::process::getegid().is_root())?;
    Guard::validate_rule(sources.plan.guard_rule.as_ref().ok_or(Error::Approval)?)?;
    let repository = ImageRepository::try_from(repository).map_err(|_| Error::ImageProvenance)?;
    let profile = &sources.profile;
    let setup = profile.setup();
    let uid = setup.uid;
    let destination = Barrier::acquisition(uid)?;
    let check_fresh = || {
        barrier.fresh()?;
        barrier.checkpoint()?.fresh()?;
        barrier.receipt()?.fresh()?;
        destination.fresh()
    };
    check_fresh()?;
    let origin = origin::Evidence::pin(uid, &repository, profile)?;
    let (image_id, manifest_digest) = profile.image_identity();
    sources.authorize()?;

    let instance = profile.unbound(sources.inventory())?;
    let check = || {
        sources
            .check()
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    };
    let ready = profile.prepare(&instance, &check).await?;
    let record = Record {
        version: 1,
        repository,
        owner_uid: uid,
        instance: setup.instance.clone(),
        image_id: image_id.to_owned(),
        manifest_digest: manifest_digest.to_owned(),
        approval_sha256: profile.fingerprint(),
    };
    let bytes = serde_json::to_vec(&record).map_err(|_| Error::Approval)?;
    destination.persist_checked(&bytes, || {
        barrier.fresh()?;
        barrier.checkpoint()?.fresh()?;
        barrier.receipt()?.fresh()?;
        origin.check()?;
        sources.authorize()?;
        ready.configuration(&sources.config)?;
        ready.check()?;
        sources.current()
    })?;
    Acquisition::pin(uid, &setup.instance, Sha256::digest(&bytes).into(), profile)?.check()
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
