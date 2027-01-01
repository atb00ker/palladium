//! Check staged evidence while the rootful workload remains stopped.
use std::io::{self, Write};

use palladium_firewall::image_repository::ImageRepository;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::linux::restore::IntentStore;
use crate::linux::restore::podman::launch::phases::Journal;
use crate::linux::restore::podman::launch::proof::{binding, decode};
use crate::linux::restore::podman::launch::{PODMAN, inspect};
use crate::linux::restore::podman::{Source, anchors, compare};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Error, Plan, full_id, runtime};

const MAX_RECORD: u64 = 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    repository: ImageRepository,
    image_id: String,
    manifest_digest: String,
    approval_sha256: [u8; 32],
}

impl Record {
    fn verify_approval(&self, plan: &Plan, approval: [u8; 32]) -> Result<(), Error> {
        if self.version != 1
            || plan.image_repository.as_ref() != Some(&self.repository)
            || plan.image_id != self.image_id
            || self.approval_sha256 != approval
            || !self
                .manifest_digest
                .strip_prefix("sha256:")
                .is_some_and(full_id)
        {
            return Err(Error::ImageProvenance);
        }
        Ok(())
    }

    fn verify_container(&self, local: &Value, remote: &Value) -> Result<(), Error> {
        if local["ImageDigest"] != self.manifest_digest
            || remote["ImageDigest"] != self.manifest_digest
        {
            return Err(Error::ImageProvenance);
        }
        Ok(())
    }

    fn verify_image(&self, images: &Value) -> Result<(), Error> {
        let Some([image]) = images.as_array().map(Vec::as_slice) else {
            return Err(Error::ImageProvenance);
        };
        let id = image["Id"].as_str().ok_or(Error::ImageProvenance)?;
        if id.strip_prefix("sha256:").unwrap_or(id) != self.image_id
            || image["Digest"] != self.manifest_digest
        {
            return Err(Error::ImageProvenance);
        }
        Ok(())
    }
}

pub(crate) fn verify_acquisition(id: &str) -> Result<(), Error> {
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let anchor = anchors()?;
    let source = Source::open(&store, id, &anchor)?;
    let staged = Assignment::open(id)?;
    if staged.bytes()? != source.bytes {
        return Err(Error::Approval);
    }
    let directory = RestoreDirectory::open(store::ROOT)?;
    let journal = Journal::new(&directory, id);
    let result = format!("{id}.podman-result");
    let require_idle = || {
        journal.require(0)?;
        if !store.directory.absent(&result)?
            || !store.directory.absent(&format!(".{result}.pending"))?
        {
            return Err(Error::Pending);
        }
        Ok(())
    };
    require_idle()?;
    let approved = binding(&staged)?;
    let name = format!("{id}.podman-acquisition.json");
    let file = store.completed(&name)?;
    let bytes = store::read(&file, MAX_RECORD)?;
    let record: Record = decode(&bytes)?;
    record.verify_approval(&source.plan, approved.persistent)?;

    let parent = store::open(
        &format!("/sys/fs/cgroup/{}", source.plan.slice()),
        OFlags::PATH | OFlags::DIRECTORY,
    )?;
    let guard = source.guard.admit_pinned(&parent)?;
    let socket = source.plan.engine.endpoint()?;
    let args = [
        "--remote=false",
        "image",
        "inspect",
        "--",
        record.image_id.as_str(),
    ];
    for _ in 0..2 {
        compare(&store, id, || {
            source.snapshot(|plan| {
                inspect(plan, &socket, |local, remote| {
                    record.verify_container(local, remote)?;
                    record.verify_image(&socket.inspect(&args[1..])?)?;
                    record.verify_image(&runtime::inspect(PODMAN, &args)?)
                })
            })
        })?;
        store.recheck(&name, &file, MAX_RECORD, &bytes)?;
        if binding(&staged)? != approved {
            return Err(Error::Approval);
        }
        require_idle()?;
        source.recheck()?;
        source.guard.recheck_pinned_admission(&guard, &parent)?;
    }
    writeln!(
        io::stdout().lock(),
        "The stopped Podman image matches the acquisition approval."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    use crate::linux::Engine;

    fn proof() -> (Plan, Record) {
        let mut plan = crate::linux::fixture(Engine::Podman);
        let repository =
            ImageRepository::try_from("registry.example/team/image".to_owned()).unwrap();
        plan.image_repository = Some(repository.clone());
        let record = Record {
            version: 1,
            repository,
            image_id: plan.image_id.clone(),
            manifest_digest: format!("sha256:{}", "b".repeat(64)),
            approval_sha256: [1; 32],
        };
        (plan, record)
    }

    #[test]
    fn requires_the_exact_rootful_approval_and_repository() {
        let (mut plan, mut record) = proof();
        assert!(record.verify_approval(&plan, [1; 32]).is_ok());
        assert!(record.verify_approval(&plan, [2; 32]).is_err());
        plan.image_repository = None;
        assert!(record.verify_approval(&plan, [1; 32]).is_err());
        plan.image_repository = Some(record.repository.clone());
        record.manifest_digest = "sha256:short".into();
        assert!(record.verify_approval(&plan, [1; 32]).is_err());
    }

    #[test]
    fn rejects_stale_primary_manifest_even_with_the_exact_image_and_repository_alias() {
        let (_, record) = proof();
        let matched = json!({"ImageDigest": record.manifest_digest});
        let stale_digest = format!("sha256:{}", "c".repeat(64));
        let stale = json!({"ImageDigest": stale_digest});
        assert!(record.verify_container(&matched, &matched).is_ok());
        assert!(record.verify_container(&stale, &matched).is_err());
        assert!(record.verify_container(&matched, &stale).is_err());
        assert!(record.verify_container(&json!({}), &matched).is_err());

        let image = json!([{"Id": record.image_id, "Digest": record.manifest_digest}]);
        let stale_image = json!([{
            "Id": record.image_id,
            "Digest": stale_digest,
            "RepoDigests": [format!("{}@{}", record.repository.as_str(), record.manifest_digest)],
        }]);
        assert!(record.verify_image(&image).is_ok());
        assert!(record.verify_image(&stale_image).is_err());
        assert!(record.verify_image(&json!([])).is_err());
    }
}
