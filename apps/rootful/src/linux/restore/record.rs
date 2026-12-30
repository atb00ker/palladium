use std::fs::File;
use std::io::Read;

use palladium_firewall::contract::v2::WorkloadKind;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::restore::{Intent, IntentStore, Seal, VERSION, inventory, lease};
use crate::linux::store::RestoreDirectory;
use crate::linux::{Engine, Error, Plan, full_id, store};

const MAX_RECORD: u64 = 4096;
const RECORD_VERSION: u32 = 1;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    version: u32,
    boot_id: String,
    nonce: [u8; 32],
    instance: String,
    subject: Intent,
    seal: [u8; 32],
}

pub(super) fn valid_boot(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => byte == b'4',
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

pub(super) fn boot_id() -> Result<String, Error> {
    let source = store::open("/proc/sys/kernel/random/boot_id", OFlags::RDONLY)?;
    let bytes = store::read(&source, 37)?;
    let boot = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|line| line.strip_suffix('\n'))
        .filter(|boot| valid_boot(boot))
        .ok_or(Error::Approval)?;
    Ok(boot.to_owned())
}

impl Record {
    pub(super) fn new(plan: &Plan, digest: [u8; 32], seal: &Seal) -> Result<Self, Error> {
        let mut nonce = [0; 32];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let record = Self {
            version: RECORD_VERSION,
            boot_id: boot_id()?,
            nonce,
            instance: plan.instance()?.to_owned(),
            subject: seal.intent.clone(),
            seal: Sha256::digest(&seal.bytes).into(),
        };
        record.check(plan, digest, seal)?;
        Ok(record)
    }

    pub(super) fn check(&self, plan: &Plan, digest: [u8; 32], seal: &Seal) -> Result<(), Error> {
        if self.instance != plan.instance()?
            || self.subject != Intent::new(plan, digest, seal.intent.metadata)
            || self.seal != <[u8; 32]>::from(Sha256::digest(&seal.bytes))
        {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(super) fn fingerprints(&self) -> ([u8; 32], [u8; 32]) {
        (self.seal, self.subject.assignment)
    }

    pub(super) fn parse(id: &str, bytes: &[u8]) -> Result<Self, Error> {
        let record: Self = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
        let subject = &record.subject;
        if record.version != RECORD_VERSION
            || !valid_boot(&record.boot_id)
            || record.nonce == [0; 32]
            || !inventory::valid_instance(&record.instance)
            || subject.version != VERSION
            || subject.engine != Engine::Docker
            || subject.target.kind != WorkloadKind::Container
            || !full_id(&subject.target.id)
            || subject.container_id != id
            || !full_id(&subject.image_id)
            || subject.nonce == [0; 16]
            || subject.generation == 0
        {
            return Err(Error::Approval);
        }
        Ok(record)
    }

    pub(super) fn current(id: &str, file: &File, digest: [u8; 32]) -> Result<Self, Error> {
        let bytes = store::read(file, MAX_RECORD)?;
        let record = Self::parse(id, &bytes)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != digest || record.boot_id != boot_id()? {
            return Err(Error::Approval);
        }
        Ok(record)
    }
}

pub(super) struct Pending {
    pub(super) store: IntentStore,
    file: File,
    bytes: Vec<u8>,
    pub(super) record: Option<Record>,
}

impl Pending {
    pub(super) fn read(directory: RestoreDirectory, id: &str) -> Result<Option<Self>, Error> {
        let marker = lease::marker(id);
        if directory.absent(&marker)? {
            return Ok(None);
        }
        let store = IntentStore::existing(directory, id)?;
        // Never take the attempt lock. The callback checks that lock for liveness.
        let file = store.completed(&marker)?;
        let bytes = store::read(&file, MAX_RECORD)?;
        // Nonce-only records are observable but can never prove a boot or an approval.
        let record = if bytes.len() == 32 {
            None
        } else {
            Some(Record::parse(id, &bytes)?)
        };
        Ok(Some(Self {
            store,
            file,
            bytes,
            record,
        }))
    }

    pub(super) fn prior(&self, boot: &str) -> Result<&Record, Error> {
        let record = self.record.as_ref().ok_or(Error::Pending)?;
        if boot_id()? != boot
            || record.boot_id == boot
            || serde_json::to_vec(record).map_err(|_| Error::Restore)? != self.bytes
        {
            return Err(Error::Pending);
        }
        Ok(record)
    }

    pub(super) fn recheck(&self, id: &str) -> Result<(), Error> {
        self.store
            .recheck(&lease::marker(id), &self.file, MAX_RECORD, &self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::fixture;
    use crate::linux::restore::tests::TestDirectory;
    use serde_json::json;

    fn seal(temp: &TestDirectory, plan: &Plan) -> Seal {
        let intent = Intent::new(plan, [1; 32], [2; 32]);
        let bytes = serde_json::to_vec(&intent).unwrap();
        let directory = temp.protected();
        directory.publish("seal", &bytes, || Ok(())).unwrap();
        let file = directory.private("seal", OFlags::RDONLY).unwrap();
        Seal {
            file,
            bytes,
            intent,
        }
    }

    #[test]
    fn persists_only_exact_approved_subject_and_fingerprints() {
        let temp = TestDirectory::new();
        let mut plan = fixture(Engine::Docker);
        let mut seal = seal(&temp, &plan);
        let record = Record::new(&plan, [1; 32], &seal).unwrap();
        assert_eq!(record.boot_id, boot_id().unwrap());
        assert_eq!(record.instance, "docker-main");
        assert_eq!(record.subject, seal.intent);
        assert_eq!(record.seal, <[u8; 32]>::from(Sha256::digest(&seal.bytes)));
        let next = Record::new(&plan, [1; 32], &seal).unwrap();
        assert_ne!(record.nonce, next.nonce);
        assert!(record.check(&plan, [3; 32], &seal).is_err());
        plan.generation += 1;
        assert!(record.check(&plan, [1; 32], &seal).is_err());
        plan.generation -= 1;
        plan.instance = Some("other".into());
        assert!(record.check(&plan, [1; 32], &seal).is_err());
        plan.instance = Some("docker-main".into());
        seal.bytes.push(b' ');
        assert!(record.check(&plan, [1; 32], &seal).is_err());
    }

    #[test]
    fn refuses_unsupported_or_malformed_records() {
        let temp = TestDirectory::new();
        let plan = fixture(Engine::Docker);
        let seal = seal(&temp, &plan);
        let record = Record::new(&plan, [1; 32], &seal).unwrap();
        let id = &plan.container_id;
        let bytes = serde_json::to_vec(&record).unwrap();
        Record::parse(id, &bytes).unwrap();
        assert!(Record::parse(&"c".repeat(64), &bytes).is_err());
        assert!(Record::parse(id, &[3; 32]).is_err());
        let original = serde_json::to_value(record).unwrap();
        for (field, invalid) in [
            ("version", json!(23)),
            ("unknown", json!(1)),
            ("nonce", json!([1])),
            ("boot_id", json!("")),
            ("boot_id", json!("00000000-0000-0000-0000-000000000000")),
            ("instance", json!("bad/path")),
        ] {
            let mut changed = original.clone();
            changed[field] = invalid;
            assert!(Record::parse(id, &serde_json::to_vec(&changed).unwrap()).is_err());
        }
    }

    #[test]
    fn prior_boot_never_validates_a_lease() {
        let temp = TestDirectory::new();
        let plan = fixture(Engine::Docker);
        let seal = seal(&temp, &plan);
        let mut record = Record::new(&plan, [1; 32], &seal).unwrap();
        let first = if record.boot_id.starts_with('0') {
            "1"
        } else {
            "0"
        };
        record.boot_id.replace_range(0..1, first);
        let bytes = serde_json::to_vec(&record).unwrap();
        let directory = temp.protected();
        directory.publish("attempt", &bytes, || Ok(())).unwrap();
        let file = directory.private("attempt", OFlags::RDONLY).unwrap();
        Record::parse(&plan.container_id, &bytes).unwrap();
        assert!(Record::current(&plan.container_id, &file, Sha256::digest(bytes).into()).is_err());
    }
}
