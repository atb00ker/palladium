//! Publish or check evidence while the rootful workload remains stopped.
use std::fs::File;
use std::io::{self, Write};

use palladium_firewall::image_origin::{MAX_DOCUMENT_BYTES, verify_documents};
use palladium_firewall::image_repository::ImageRepository;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::linux::engine::Endpoint;
use sha2::{Digest, Sha256};

use crate::linux::restore::podman::launch::phases::Journal;
use crate::linux::restore::podman::launch::proof::{binding, decode, encode};
use crate::linux::restore::podman::launch::{PODMAN, inspect};
use crate::linux::restore::podman::{OWNER_START, OWNER_STOP};
use crate::linux::restore::podman::{Source, anchors, compare};
use crate::linux::restore::record::boot_id;
use crate::linux::restore::{IntentStore, lease, require_no_tickets};
use crate::linux::runtime::ADAPTER_RUNTIME;
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Error, Plan, full_id, runtime};

const MAX_RECORD: u64 = 4096;

#[derive(Clone, Copy)]
enum Action<'a> {
    Enroll {
        manifest_digest: &'a str,
    },
    #[cfg(debug_assertions)]
    Verify,
    #[cfg(debug_assertions)]
    Publish,
}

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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    version: u8,
    repository: ImageRepository,
    manifest_digest: String,
    approval_sha256: [u8; 32],
}

impl Authority {
    fn receipt(
        &self,
        plan: &Plan,
        approval: [u8; 32],
        manifest: &[u8],
        config: &[u8],
    ) -> Result<Record, Error> {
        let record = Record {
            version: self.version,
            repository: self.repository.clone(),
            image_id: plan.image_id.clone(),
            manifest_digest: self.manifest_digest.clone(),
            approval_sha256: self.approval_sha256,
        };
        record.verify_approval(plan, approval)?;
        if !verify_documents(
            manifest,
            config,
            &record.manifest_digest,
            &record.image_id,
            |bytes| Sha256::digest(bytes).into(),
        ) {
            return Err(Error::ImageProvenance);
        }
        Ok(record)
    }
}

struct Held {
    name: String,
    file: File,
    bytes: Vec<u8>,
    limit: u64,
}

impl Held {
    fn open(directory: &RestoreDirectory, name: &str) -> Result<File, Error> {
        if !directory.absent(&format!(".{name}.pending"))? {
            return Err(Error::Restore);
        }
        directory.private(name, OFlags::RDONLY)
    }

    fn pin(directory: &RestoreDirectory, name: String, limit: u64) -> Result<Self, Error> {
        let file = Self::open(directory, &name)?;
        let bytes = store::read(&file, limit)?;
        Ok(Self {
            name,
            file,
            bytes,
            limit,
        })
    }

    fn check(&self, directory: &RestoreDirectory) -> Result<(), Error> {
        let current = Self::open(directory, &self.name)?;
        if store::identity(&current)? != store::identity(&self.file)?
            || store::read(&current, self.limit)? != self.bytes
        {
            return Err(Error::Restore);
        }
        Ok(())
    }
}

pub(super) struct StoppedEvidence {
    receipt: Held,
    record: Record,
}

impl StoppedEvidence {
    pub(super) fn pin(
        directory: &RestoreDirectory,
        plan: &Plan,
        approval: [u8; 32],
    ) -> Result<Self, Error> {
        let receipt = Held::pin(
            directory,
            format!("{}.podman-acquisition.json", plan.container_id),
            MAX_RECORD,
        )?;
        let record: Record = decode(&receipt.bytes)?;
        record.verify_approval(plan, approval)?;
        Ok(Self { receipt, record })
    }

    pub(super) fn binding(&self, directory: &RestoreDirectory) -> Result<[u8; 32], Error> {
        self.receipt.check(directory)?;
        let mut digest = Sha256::new();
        digest.update(b"palladium.podman.acquisition.v1");
        digest.update(encode(&store::identity(&self.receipt.file)?)?);
        digest.update(&self.receipt.bytes);
        Ok(digest.finalize().into())
    }

    pub(super) fn verify_runtime(
        &self,
        socket: &Endpoint,
        local: &Value,
        remote: &Value,
    ) -> Result<(), Error> {
        verify_runtime(&self.record, socket, local, remote)
    }
}

fn verify_runtime(
    record: &Record,
    socket: &Endpoint,
    local: &Value,
    remote: &Value,
) -> Result<(), Error> {
    record.verify_container(local, remote)?;
    let args = ["--remote=false", "image", "inspect", "--", &record.image_id];
    record.verify_image(&socket.inspect(&args[1..])?)?;
    record.verify_image(&runtime::inspect(PODMAN, &args)?)
}

pub(crate) fn enroll_acquisition(id: &str, manifest_digest: &str) -> Result<(), Error> {
    if !manifest_digest.strip_prefix("sha256:").is_some_and(full_id) {
        return Err(Error::ImageProvenance);
    }
    preflight(id, Action::Enroll { manifest_digest })
}

#[cfg(debug_assertions)]
pub(crate) fn verify_acquisition(id: &str) -> Result<(), Error> {
    preflight(id, Action::Verify)
}

#[cfg(debug_assertions)]
pub(crate) fn publish_acquisition(id: &str) -> Result<(), Error> {
    preflight(id, Action::Publish)
}

fn preflight(id: &str, action: Action<'_>) -> Result<(), Error> {
    let enroll = matches!(action, Action::Enroll { .. });
    let boot = boot_id()?;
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
        lease::require_absent(&store.directory, id)?;
        require_no_tickets(&directory, id)?;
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
    let (record, evidence) = match action {
        #[cfg(debug_assertions)]
        Action::Verify => {
            let file = Held::pin(&store.directory, name.clone(), MAX_RECORD)?;
            let record: Record = decode(&file.bytes)?;
            record.verify_approval(&source.plan, approved.persistent)?;
            (record, vec![file])
        }
        _ => {
            if !store.directory.absent(&name)?
                || !store.directory.absent(&format!(".{name}.pending"))?
            {
                return Err(Error::Approval);
            }
            let manifest = Held::pin(
                &store.directory,
                format!("{id}.podman-origin-manifest.json"),
                MAX_DOCUMENT_BYTES,
            )?;
            let config = Held::pin(
                &store.directory,
                format!("{id}.podman-origin-config.json"),
                MAX_DOCUMENT_BYTES,
            )?;
            let (authority, held_authority) = match action {
                Action::Enroll { manifest_digest } => (
                    Authority {
                        version: 1,
                        repository: source
                            .plan
                            .image_repository
                            .clone()
                            .ok_or(Error::ImageProvenance)?,
                        manifest_digest: manifest_digest.into(),
                        approval_sha256: approved.persistent,
                    },
                    None,
                ),
                #[cfg(debug_assertions)]
                _ => {
                    let file = Held::pin(
                        &store.directory,
                        format!("{id}.podman-origin.json"),
                        MAX_RECORD,
                    )?;
                    if file.bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
                        return Err(Error::ImageProvenance);
                    }
                    let authority =
                        serde_json::from_slice(&file.bytes).map_err(|_| Error::ImageProvenance)?;
                    (authority, Some(file))
                }
            };
            let record = authority.receipt(
                &source.plan,
                approved.persistent,
                &manifest.bytes,
                &config.bytes,
            )?;
            let mut evidence = vec![manifest, config];
            evidence.extend(held_authority);
            (record, evidence)
        }
    };

    let parent = store::open(
        &format!("/sys/fs/cgroup/{}", source.plan.slice()),
        OFlags::PATH | OFlags::DIRECTORY,
    )?;
    let socket = source.plan.engine.endpoint()?;
    let observe = || {
        if boot_id()? != boot {
            return Err(Error::Approval);
        }
        compare(&store, id, || {
            source.snapshot(|plan| {
                inspect(plan, &socket, |local, remote| {
                    verify_runtime(&record, &socket, local, remote)
                })
            })
        })?;
        for file in &evidence {
            file.check(&store.directory)?;
        }
        store.recheck_lock()?;
        if binding(&staged)? != approved {
            return Err(Error::Approval);
        }
        require_idle()?;
        source.recheck()?;
        if enroll {
            palladium_firewall_guard::verify_confirmed_image_rule(
                &record.repository,
                &source.plan.rule,
            )
            .map_err(|_| Error::ImagePolicy)?;
        }
        Ok(())
    };
    if enroll {
        observe()?;
        source.guard.install_pinned(&parent)?;
    }
    let guard = source.guard.admit_pinned(&parent)?;
    let verify = || {
        observe()?;
        Ok(source.guard.recheck_pinned_admission(&guard, &parent)?)
    };
    verify()?;
    let mut output = io::stdout().lock();
    match action {
        Action::Enroll { .. } => {
            store.directory.publish(&name, &encode(&record)?, verify)?;
            write!(output, "{}", owner_unit(id, &boot))?;
        }
        #[cfg(debug_assertions)]
        Action::Verify => {
            verify()?;
            writeln!(
                output,
                "The stopped Podman image matches the acquisition approval."
            )?;
        }
        #[cfg(debug_assertions)]
        Action::Publish => {
            store.directory.publish(&name, &encode(&record)?, verify)?;
            writeln!(output, "Published evidence for the stopped Podman image.")?;
        }
    }
    Ok(())
}

fn owner_unit(id: &str, boot: &str) -> String {
    format!(
        "[Unit]\nDescription=Palladium guarded Podman workload {id}\n\
         After=podman.socket palladium-firewalld.service\n\n\
         [Service]\nType=exec\nExitType=main\nSlice=system.slice\n\
         Delegate=no\nRestart=no\nRemainAfterExit=no\nKillMode=control-group\n\
         TimeoutStopSec=30s\nKillSignal=SIGTERM\nFinalKillSignal=SIGKILL\n\
         SendSIGKILL=yes\nSendSIGHUP=no\n\
         ExecStart={ADAPTER_RUNTIME} {OWNER_START} {boot} {id}\n\
         ExecStopPost={ADAPTER_RUNTIME} {OWNER_STOP} {boot} {id}\n"
    )
}
#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    use crate::linux::Engine;

    #[test]
    fn enrolled_unit_names_only_the_supervised_boot_and_subject() {
        let id = "a".repeat(64);
        let boot = "11111111-2222-4333-8444-555555555555";
        let unit = owner_unit(&id, boot);
        assert!(unit.contains(&format!(
            "ExecStart={ADAPTER_RUNTIME} {OWNER_START} {boot} {id}\n"
        )));
        assert!(unit.contains(&format!(
            "ExecStopPost={ADAPTER_RUNTIME} {OWNER_STOP} {boot} {id}\n"
        )));
        assert!(unit.contains("\nRestart=no\n"));
        assert!(!unit.contains("[Install]"));
    }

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
