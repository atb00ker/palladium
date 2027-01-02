//! A boot-local client record identifies the one direct child. Neither the
//! record nor the visible CLI label suffices without the live controller.
use std::fs::{File, TryLockError};
use std::io::Read;
#[cfg(test)]
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use palladium_firewall_guard::ProgramIdentity;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::restore::podman::launch::acquisition::StoppedEvidence;
use crate::linux::restore::podman::launch::restart::Successor;
use crate::linux::restore::podman::origin::{
    self, CONMON, Controller, Identity, Mode, PODMAN, Process,
};
use crate::linux::restore::podman::{ANCHOR, MAX_BASELINE, anchors};
use crate::linux::restore::record::{boot_id, valid_boot};
use crate::linux::restore::{IntentStore, lease, require_no_tickets};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Engine, Error, Plan, full_id, runtime};

const VERSION: u32 = 2;
const OWNER_STOP_VERSION: u32 = 3;
const ACQUISITION_VERSION: u32 = 4;
const SUCCESSOR_VERSION: u32 = 5;

pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::Approval)
}

pub(super) fn decode<T: for<'a> Deserialize<'a> + Serialize>(bytes: &[u8]) -> Result<T, Error> {
    let value = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
    if encode(&value)? != bytes {
        return Err(Error::Approval);
    }
    Ok(value)
}

fn random() -> Result<[u8; 32], Error> {
    let mut nonce = [0; 32];
    store::open("/dev/urandom", OFlags::RDONLY)?.read_exact(&mut nonce)?;
    if nonce == [0; 32] {
        return Err(Error::Approval);
    }
    Ok(nonce)
}

fn digest_file(digest: &mut Sha256, file: &File, max: u64) -> Result<[u8; 32], Error> {
    let hash = Sha256::digest(store::read(file, max)?);
    digest.update(encode(&store::identity(file)?)?);
    digest.update(hash);
    Ok(hash.into())
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Approval {
    pub(super) persistent: [u8; 32],
    live: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct HistoricalApproval {
    pub(super) persistent: [u8; 32],
    pub(super) acquisition: Option<[u8; 32]>,
    pub(super) label: String,
    pub(super) boot: String,
}

fn persistent(
    assignment: [u8; 32],
    baseline: [u8; 32],
    anchor: [u8; 32],
    inventory: [u8; 32],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"palladium.podman.approval.v2");
    for hash in [assignment, baseline, anchor, inventory] {
        digest.update(hash);
    }
    digest.finalize().into()
}

pub(super) fn binding(staged: &Assignment) -> Result<Approval, Error> {
    staged.recheck()?;
    observe(&staged.plan, staged.digest())
}

// Called under either the launch assignment lock or the recovery staging
// lock. Never inspect through the Podman API during an OCI callback.
pub(super) fn observe(plan: &Plan, expected: [u8; 32]) -> Result<Approval, Error> {
    let id = &plan.container_id;
    if plan.engine != Engine::Podman {
        return Err(Error::Approval);
    }
    plan.instance()?;
    let directory = IntentStore::directory()?;
    let transient = RestoreDirectory::open(store::ROOT)?;
    require_no_tickets(&transient, id)?;
    let mut digest = Sha256::new();
    digest.update(b"palladium.podman.live.v2");
    let mut read = |directory: &RestoreDirectory, suffix: &str, max: u64| {
        if !directory.absent(&format!(".{id}.{suffix}.pending"))? {
            return Err(Error::Approval);
        }
        let file = directory.private(&format!("{id}.{suffix}"), OFlags::RDONLY)?;
        digest_file(&mut digest, &file, max)
    };
    let assignment = read(&directory, "assignment", store::MAX_ASSIGNMENT)?;
    let baseline = read(&directory, "podman", MAX_BASELINE)?;
    read(&directory, "lock", 0)?;
    if assignment != expected || read(&transient, "json", store::MAX_ASSIGNMENT)? != expected {
        return Err(Error::Approval);
    }
    let file = anchors()?.private(ANCHOR, OFlags::RDONLY)?;
    let anchor = digest_file(&mut digest, &file, 32)?;
    let inventory = store::open(
        "/etc/palladium/firewall-inventory.json",
        OFlags::RDONLY | OFlags::NONBLOCK,
    )?;
    let meta = inventory.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 || !meta.is_file() || meta.nlink() != 1 {
        return Err(Error::Approval);
    }
    let config = digest_file(&mut digest, &inventory, 256 * 1024)?;
    for path in [
        PODMAN,
        CONMON,
        runtime::ADAPTER_RUNTIME,
        plan.engine.path(),
        "/usr/bin/palladium-inventory",
        "/usr/bin/systemctl",
        "/usr/bin/timeout",
    ] {
        digest.update(encode(&origin::trusted(path)?)?);
    }
    let slice = store::open(
        &format!("/sys/fs/cgroup/{}", plan.slice()),
        OFlags::PATH | OFlags::DIRECTORY,
    )?;
    digest.update(encode(&store::identity(&slice)?)?);
    digest.update(encode(&plan.engine.endpoint()?.identity())?);
    Ok(Approval {
        persistent: persistent(assignment, baseline, anchor, config),
        live: digest.finalize().into(),
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    version: u32,
    boot: String,
    id: String,
    instance: String,
    nonce: [u8; 32],
    pub(super) label: String,
    pub(super) controller: Controller,
    descriptor: i32,
    pub(super) deadline: u64,
    approval: Approval,
    checksum: [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) mode: Option<Mode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acquisition: Option<[u8; 32]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    predecessor: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Client {
    digest: [u8; 32],
    marker: Identity,
    pub(super) child: Process,
}

impl Client {
    pub(super) fn new(file: &File, attempt: &Attempt, child: Process) -> Result<Self, Error> {
        Ok(Self {
            digest: Sha256::digest(encode(attempt)?).into(),
            marker: store::identity(file)?,
            child,
        })
    }

    pub(super) fn program_comparison(&self, program: ProgramIdentity) -> [u8; 32] {
        program.comparison_digest(&self.digest)
    }

    // A completed result is historical evidence only. Its lease has ended.
    // Return no capability and never take the supervisor's marker lock.
    pub(super) fn completed(
        &self,
        file: &File,
        bytes: &[u8],
        plan: &Plan,
        current: Approval,
        mode: Option<Mode>,
    ) -> Result<Attempt, Error> {
        let attempt: Attempt = decode(bytes)?;
        attempt.validate(plan)?;
        if attempt.boot != boot_id()?
            || attempt.mode != mode
            || attempt.approval != current
            || Self::new(file, &attempt, self.child)? != *self
        {
            return Err(Error::Approval);
        }
        Ok(attempt)
    }

    pub(super) fn check(&self, staged: &Assignment, label: &str) -> Result<Attempt, Error> {
        let id = &staged.plan.container_id;
        let directory = IntentStore::directory()?;
        let file = directory.private(&lease::marker(id), OFlags::RDONLY)?;
        let bytes = store::read(&file, 4096)?;
        let attempt = self.match_request(&bytes, label, store::identity(&file)?)?;
        attempt.verify(staged)?;
        Ok(attempt)
    }

    fn match_request(&self, bytes: &[u8], label: &str, marker: Identity) -> Result<Attempt, Error> {
        let attempt: Attempt = decode(bytes)?;
        if self.digest != <[u8; 32]>::from(Sha256::digest(bytes))
            || label != attempt.label
            || marker != self.marker
        {
            return Err(Error::Approval);
        }
        Ok(attempt)
    }

    pub(super) fn check_historical(
        &self,
        file: &File,
        bytes: &[u8],
        label: &str,
    ) -> Result<(), Error> {
        self.match_request(bytes, label, store::identity(file)?)
            .map(drop)
    }
}

impl Attempt {
    pub(super) fn begin(
        store: &IntentStore,
        staged: &Assignment,
        boot: &str,
        controller: Controller,
        mode: Option<Mode>,
        (approval, acquisition): (Approval, Option<[u8; 32]>),
        successor: Option<&Successor>,
    ) -> Result<(Self, File), Error> {
        let id = &staged.plan.container_id;
        let mut label = String::new();
        for byte in random()? {
            std::fmt::Write::write_fmt(&mut label, format_args!("{byte:02x}"))
                .map_err(|_| Error::Approval)?;
        }
        let nonce = random()?;
        let instance = staged.plan.instance()?.to_owned();
        let deadline = store::seconds()?
            .checked_add(store::WINDOW_SECONDS)
            .ok_or(Error::Approval)?;
        let mut published = None;
        let file = store.directory.publish_record_with(
            &lease::marker(id),
            successor.is_some(),
            |file| {
                let mut attempt = Self {
                    version: if successor.is_some() {
                        SUCCESSOR_VERSION
                    } else if acquisition.is_some() {
                        ACQUISITION_VERSION
                    } else if mode.is_some() {
                        OWNER_STOP_VERSION
                    } else {
                        VERSION
                    },
                    boot: boot.to_owned(),
                    id: id.clone(),
                    instance,
                    nonce,
                    label,
                    controller,
                    descriptor: file.as_raw_fd(),
                    deadline,
                    approval,
                    checksum: [0; 32],
                    mode,
                    acquisition,
                    predecessor: successor.map(Successor::proof),
                };
                attempt.checksum = attempt.checksum()?;
                let bytes = encode(&attempt)?;
                published = Some(attempt);
                Ok(bytes)
            },
            || {
                store.recheck_lock()?;
                if let Some(successor) = successor {
                    successor.before_attempt(store, staged)?;
                }
                if boot_id()? != boot || binding(staged)? != approval {
                    return Err(Error::Approval);
                }
                Ok(())
            },
            || store.directory.sync(),
        )?;
        Ok((published.ok_or(Error::Pending)?, file))
    }

    pub(super) fn acquisition_binding(&self) -> Result<(Approval, [u8; 32]), Error> {
        Ok((
            self.approval,
            self.acquisition.ok_or(Error::ImageProvenance)?,
        ))
    }

    // Detect corruption of the historical fields as well as both digests.
    // The host administrator and protected store remain trust boundaries.
    fn checksum(&self) -> Result<[u8; 32], Error> {
        let domain = if self.predecessor.is_some() {
            "palladium.podman.attempt.v5"
        } else if self.acquisition.is_some() {
            "palladium.podman.attempt.v4"
        } else if self.mode.is_some() {
            "palladium.podman.attempt.v3"
        } else {
            "palladium.podman.attempt.v2"
        };
        let mut digest = Sha256::new();
        digest.update(encode(&(
            domain,
            self.version,
            &self.boot,
            &self.id,
            &self.instance,
            self.nonce,
            &self.label,
            &self.controller,
            self.descriptor,
            self.deadline,
            self.approval,
        ))?);
        if let Some(mode) = self.mode {
            digest.update(encode(&mode)?);
        }
        if let Some(acquisition) = self.acquisition {
            digest.update(acquisition);
        }
        if let Some(predecessor) = self.predecessor {
            digest.update(predecessor);
        }
        Ok(digest.finalize().into())
    }

    fn validate(&self, plan: &Plan) -> Result<(), Error> {
        let format_valid = match (self.version, self.mode, self.acquisition, self.predecessor) {
            (VERSION, None, None, None)
            | (OWNER_STOP_VERSION, Some(Mode::StopOnOwnerDeath), None, None) => {
                plan.image_repository.is_none()
            }
            (ACQUISITION_VERSION, Some(Mode::StopOnOwnerDeath), Some(digest), None) => {
                digest != [0; 32] && plan.image_repository.is_some()
            }
            (SUCCESSOR_VERSION, Some(Mode::StopOnOwnerDeath), Some(digest), Some(predecessor)) => {
                digest != [0; 32]
                    && predecessor != [0; 32]
                    && plan.image_repository.is_some()
                    && matches!(plan.guard_profile, crate::linux::GuardProfile::Redundant)
            }
            _ => false,
        };
        if !format_valid
            || !valid_boot(&self.boot)
            || !full_id(&self.id)
            || !full_id(&self.label)
            || self.nonce == [0; 32]
            || !self.controller.valid_record()
            || self.descriptor < 0
            || self.deadline < store::WINDOW_SECONDS
            || self.approval.live == [0; 32]
            || self.approval.persistent == [0; 32]
            || plan.engine != Engine::Podman
            || self.id != plan.container_id
            || self.instance != plan.instance()?
            || self.checksum != self.checksum()?
        {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(super) fn prior(
        bytes: &[u8],
        plan: &Plan,
        boot: &str,
    ) -> Result<HistoricalApproval, Error> {
        Self::prior_version(bytes, plan, boot, &[VERSION, ACQUISITION_VERSION])
    }

    pub(super) fn prior_completed(
        bytes: &[u8],
        plan: &Plan,
        boot: &str,
    ) -> Result<HistoricalApproval, Error> {
        Self::prior_version(bytes, plan, boot, &[ACQUISITION_VERSION, SUCCESSOR_VERSION])
    }

    // Historical recovery reads the durable identities and digests before revalidating the subject.
    fn prior_version(
        bytes: &[u8],
        plan: &Plan,
        boot: &str,
        versions: &[u32],
    ) -> Result<HistoricalApproval, Error> {
        let attempt: Self = decode(bytes)?;
        attempt.validate(plan)?;
        if !versions.contains(&attempt.version) || boot_id()? != boot || attempt.boot == boot {
            return Err(Error::Pending);
        }
        Ok(HistoricalApproval {
            persistent: attempt.approval.persistent,
            acquisition: attempt.acquisition,
            label: attempt.label,
            boot: attempt.boot,
        })
    }

    pub(super) fn verify(&self, staged: &Assignment) -> Result<(), Error> {
        self.validate(&staged.plan)?;
        if self.boot != boot_id()? || self.approval != binding(staged)? {
            return Err(Error::Approval);
        }
        self.controller.verify(&self.id, &self.boot, self.mode)?;
        self.check_lock(&IntentStore::directory()?)
    }

    // Used only before workload execution. Historical recovery must remain
    // able to stop the original init even if acquisition evidence is lost.
    pub(super) fn verify_image_rule(&self, plan: &Plan) -> Result<(), Error> {
        if self.acquisition.is_none() {
            return plan.verify_confirmed_image_rule();
        }
        let directory = IntentStore::directory()?;
        let receipt = StoppedEvidence::pin(&directory, plan, self.approval.persistent)?;
        if self.acquisition != Some(receipt.binding(&directory)?) {
            return Err(Error::ImageProvenance);
        }
        let repository = plan
            .image_repository
            .as_ref()
            .ok_or(Error::ImageProvenance)?;
        palladium_firewall_guard::verify_confirmed_image_rule(repository, &plan.rule)
            .map_err(|_| Error::ImagePolicy)
    }

    fn check_lock(&self, directory: &RestoreDirectory) -> Result<(), Error> {
        let file = directory.private(&lease::marker(&self.id), OFlags::RDONLY)?;
        let owner = format!("/proc/{}/fd/{}", self.controller.owner.pid, self.descriptor);
        if store::read(&file, 4096)? != encode(self)?
            || origin::identity(&owner)? != store::identity(&file)?
            || !matches!(file.try_lock(), Err(TryLockError::WouldBlock))
            || store::seconds()? >= self.deadline
        {
            return Err(Error::Approval);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use serde_json::json;

    use super::*;
    use crate::linux::restore::tests::TestDirectory;

    fn current(file: &File) -> Attempt {
        let controller = serde_json::from_value(json!({"owner":{"pid":std::process::id(),"directory":[11,12]},"group":[13,14],"invocation":"a".repeat(32)})).unwrap();
        Attempt {
            version: VERSION,
            boot: "boot".into(),
            id: "test".into(),
            instance: "local".into(),
            nonce: [7; 32],
            label: "a".repeat(64),
            controller,
            descriptor: file.as_raw_fd(),
            deadline: store::seconds().unwrap() + 100,
            approval: Approval {
                persistent: [1; 32],
                live: [2; 32],
            },
            checksum: [0; 32],
            mode: None,
            acquisition: None,
            predecessor: None,
        }
    }

    pub(in crate::linux::restore::podman::launch) fn fixture_record(
        plan: &Plan,
        file: &File,
        boot: &str,
    ) -> Vec<u8> {
        let mut attempt = current(file);
        attempt.boot = boot.to_owned();
        attempt.id = plan.container_id.clone();
        attempt.instance = plan.instance().unwrap().to_owned();
        attempt.deadline = store::WINDOW_SECONDS;
        attempt.checksum = attempt.checksum().unwrap();
        encode(&attempt).unwrap()
    }

    #[test]
    fn completed_evidence_binds_current_boot_marker_and_both_approvals() {
        let root = TestDirectory::new();
        let directory = root.protected();
        let plan = crate::linux::fixture(Engine::Podman);
        let boot = boot_id().unwrap();
        let bytes = fixture_record(&plan, &File::open(&root.0).unwrap(), &boot);
        directory.publish("attempt", &bytes, || Ok(())).unwrap();
        let file = directory.private("attempt", OFlags::RDONLY).unwrap();
        let attempt: Attempt = decode(&bytes).unwrap();
        let client = Client::new(&file, &attempt, attempt.controller.owner).unwrap();
        client
            .completed(&file, &bytes, &plan, attempt.approval, None)
            .unwrap();
        for changed in [
            Approval {
                persistent: [9; 32],
                ..attempt.approval
            },
            Approval {
                live: [9; 32],
                ..attempt.approval
            },
        ] {
            assert!(
                client
                    .completed(&file, &bytes, &plan, changed, None)
                    .is_err()
            );
        }
        let mut previous = boot.clone();
        previous.replace_range(0..1, if boot.starts_with('0') { "1" } else { "0" });
        let prior = fixture_record(&plan, &file, &previous);
        let old: Attempt = decode(&prior).unwrap();
        let old_client = Client::new(&file, &old, old.controller.owner).unwrap();
        assert!(
            old_client
                .completed(&file, &prior, &plan, old.approval, None)
                .is_err()
        );
        let mut forged = client;
        forged.digest[0] ^= 1;
        assert!(
            forged
                .completed(&file, &bytes, &plan, attempt.approval, None)
                .is_err()
        );
        directory.publish("replacement", &bytes, || Ok(())).unwrap();
        let replacement = directory.private("replacement", OFlags::RDONLY).unwrap();
        assert!(
            client
                .completed(&replacement, &bytes, &plan, attempt.approval, None)
                .is_err()
        );
    }

    #[test]
    fn acquisition_attempt_is_owner_stop_only_and_binds_the_exact_receipt() {
        let root = TestDirectory::new();
        let file = File::open(&root.0).unwrap();
        let mut plan = crate::linux::fixture(Engine::Podman);
        let boot = boot_id().unwrap();
        let mut attempt: Attempt = decode(&fixture_record(&plan, &file, &boot)).unwrap();
        attempt.mode = Some(Mode::StopOnOwnerDeath);
        attempt.version = ACQUISITION_VERSION;
        attempt.acquisition = Some([8; 32]);
        attempt.checksum = attempt.checksum().unwrap();
        assert!(attempt.validate(&plan).is_err());
        plan.image_repository = Some("registry.example/team/image".to_owned().try_into().unwrap());
        attempt.validate(&plan).unwrap();
        let bytes = encode(&attempt).unwrap();
        let client = Client::new(&file, &attempt, attempt.controller.owner).unwrap();
        client
            .completed(&file, &bytes, &plan, attempt.approval, attempt.mode)
            .unwrap();
        assert!(Attempt::prior(&bytes, &plan, &boot).is_err());
        attempt
            .boot
            .replace_range(0..1, if boot.starts_with('0') { "1" } else { "0" });
        attempt.checksum = attempt.checksum().unwrap();
        let historical = HistoricalApproval {
            persistent: attempt.approval.persistent,
            acquisition: Some([8; 32]),
            label: attempt.label.clone(),
            boot: attempt.boot.clone(),
        };
        assert_eq!(
            Attempt::prior(&encode(&attempt).unwrap(), &plan, &boot).unwrap(),
            historical
        );
        attempt.version = SUCCESSOR_VERSION;
        attempt.predecessor = Some([7; 32]);
        plan.guard_profile = crate::linux::GuardProfile::Redundant;
        attempt.checksum = attempt.checksum().unwrap();
        attempt.validate(&plan).unwrap();
        assert!(Attempt::prior(&encode(&attempt).unwrap(), &plan, &boot).is_err());
        assert_eq!(
            Attempt::prior_completed(&encode(&attempt).unwrap(), &plan, &boot).unwrap(),
            historical
        );
        attempt.acquisition = Some([9; 32]);
        assert!(attempt.validate(&plan).is_err());
        attempt.mode = None;
        attempt.checksum = attempt.checksum().unwrap();
        assert!(attempt.validate(&plan).is_err());
    }

    #[test]
    fn validates_legacy_v2_only_on_a_later_boot() {
        let root = TestDirectory::new();
        let file = File::open(&root.0).unwrap();
        let plan = crate::linux::fixture(Engine::Podman);
        let boot = boot_id().unwrap();
        let mut prior = boot.clone();
        prior.replace_range(0..1, if boot.starts_with('0') { "1" } else { "0" });
        let bytes = fixture_record(&plan, &file, &prior);
        assert_eq!(
            Attempt::prior(&bytes, &plan, &boot).unwrap(),
            HistoricalApproval {
                persistent: [1; 32],
                acquisition: None,
                label: "a".repeat(64),
                boot: prior.clone(),
            }
        );
        assert!(Attempt::prior(&bytes, &plan, &prior).is_err());
        assert!(Attempt::prior_completed(&bytes, &plan, &boot).is_err());
        assert!(Attempt::prior(&fixture_record(&plan, &file, &boot), &plan, &boot).is_err());
        assert!(Attempt::prior(&fixture_record(&plan, &file, "malformed"), &plan, &boot).is_err());
        assert!(Attempt::prior(&[7; 32], &plan, &boot).is_err());
        assert!(Attempt::prior(&[bytes.as_slice(), b" "].concat(), &plan, &boot).is_err());
        let mut legacy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        legacy["version"] = json!(1);
        legacy["approval"] = json!(vec![1; 32]);
        legacy.as_object_mut().unwrap().remove("checksum");
        assert!(Attempt::prior(&encode(&legacy).unwrap(), &plan, &boot).is_err());
        for version in [1, 3] {
            let mut other: Attempt = decode(&bytes).unwrap();
            other.version = version;
            other.checksum = other.checksum().unwrap();
            assert!(Attempt::prior(&encode(&other).unwrap(), &plan, &boot).is_err());
        }
        let mut altered: Attempt = decode(&bytes).unwrap();
        altered.approval.live[0] ^= 1;
        assert!(Attempt::prior(&encode(&altered).unwrap(), &plan, &boot).is_err());
        let mut other = crate::linux::fixture(Engine::Docker);
        assert!(Attempt::prior(&bytes, &other, &boot).is_err());
        other.engine = Engine::Podman;
        other.instance = Some("other".to_string());
        assert!(Attempt::prior(&bytes, &other, &boot).is_err());
    }

    #[test]
    fn keeps_v2_bytes_and_limits_v3_to_current_boot_owner_stop() {
        let root = TestDirectory::new();
        let file = File::open(&root.0).unwrap();
        let plan = crate::linux::fixture(Engine::Podman);
        let boot = boot_id().unwrap();
        let legacy = fixture_record(&plan, &file, &boot);
        let mut attempt: Attempt = decode(&legacy).unwrap();
        assert_eq!(legacy, encode(&attempt).unwrap());
        assert!(
            serde_json::from_slice::<serde_json::Value>(&legacy)
                .unwrap()
                .get("mode")
                .is_none()
        );

        attempt.mode = Some(Mode::StopOnOwnerDeath);
        attempt.version = OWNER_STOP_VERSION;
        attempt.checksum = attempt.checksum().unwrap();
        let v3 = encode(&attempt).unwrap();
        let client = Client::new(&file, &attempt, attempt.controller.owner).unwrap();
        assert!(
            client
                .completed(&file, &v3, &plan, attempt.approval, attempt.mode)
                .is_ok()
        );
        assert!(
            client
                .completed(&file, &v3, &plan, attempt.approval, None)
                .is_err()
        );
        assert!(
            client
                .completed(&file, &legacy, &plan, attempt.approval, attempt.mode)
                .is_err()
        );

        attempt
            .boot
            .replace_range(0..1, if boot.starts_with('0') { "1" } else { "0" });
        attempt.checksum = attempt.checksum().unwrap();
        let prior = encode(&attempt).unwrap();
        let old_client = Client::new(&file, &attempt, attempt.controller.owner).unwrap();
        assert!(
            old_client
                .completed(&file, &prior, &plan, attempt.approval, attempt.mode)
                .is_err()
        );
        assert!(Attempt::prior(&prior, &plan, &boot).is_err());
    }

    #[test]
    fn persistent_approval_binds_each_original_input() {
        let original = persistent([1; 32], [2; 32], [3; 32], [4; 32]);
        for change in [
            persistent([9; 32], [2; 32], [3; 32], [4; 32]),
            persistent([1; 32], [9; 32], [3; 32], [4; 32]),
            persistent([1; 32], [2; 32], [9; 32], [4; 32]),
            persistent([1; 32], [2; 32], [3; 32], [9; 32]),
        ] {
            assert_ne!(original, change);
        }
    }

    #[test]
    fn copied_label_cannot_replace_live_owner_or_immutable_marker() {
        let root = TestDirectory::new();
        let directory = root.protected();
        let name = lease::marker("test");
        let mut file = directory
            .private(&name, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)
            .unwrap();
        let attempt = current(&file);
        let bytes = encode(&attempt).unwrap();
        file.write_all(&bytes).unwrap();
        assert!(attempt.check_lock(&directory).is_err());
        file.try_lock().unwrap();
        attempt.check_lock(&directory).unwrap();
        let client = Client::new(&file, &attempt, attempt.controller.owner).unwrap();
        client
            .match_request(&bytes, &attempt.label, client.marker)
            .unwrap();
        assert!(
            client
                .match_request(&bytes, &"b".repeat(64), client.marker)
                .is_err()
        );
        let mut changed = current(&file);
        changed.approval.live = [3; 32];
        assert!(
            client
                .match_request(&encode(&changed).unwrap(), &attempt.label, client.marker)
                .is_err()
        );
        directory.remove(&name).unwrap();
        directory.publish(&name, &bytes, || Ok(())).unwrap();
        let replacement = directory.private(&name, OFlags::RDONLY).unwrap();
        replacement.try_lock().unwrap();
        assert!(attempt.check_lock(&directory).is_err());
        assert!(
            client
                .match_request(
                    &bytes,
                    &attempt.label,
                    store::identity(&replacement).unwrap()
                )
                .is_err()
        );
    }

    #[test]
    fn expired_locked_marker_still_inhibits_next_attempt() {
        let root = TestDirectory::new();
        let directory = root.protected();
        let name = lease::marker("test");
        let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY;
        let mut file = directory.private(&name, flags).unwrap();
        let mut attempt = current(&file);
        attempt.deadline = 0;
        file.try_lock().unwrap();
        file.write_all(&encode(&attempt).unwrap()).unwrap();
        assert!(attempt.check_lock(&directory).is_err());
        drop(file);
        assert!(directory.private(&name, flags).is_err());
    }
}
