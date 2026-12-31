//! Authenticate a prior inhibited intent. The barrier precedes installation,
//! so it never proves that an earlier guard installation completed.
use std::fs::File;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::Error;
use crate::linux::managed::barrier::Barrier;
use crate::linux::managed::{Record, require};
use crate::linux::peer::Identity;
use crate::linux::store::boot;

pub(super) fn valid_boot(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => byte == b'4',
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

#[derive(Deserialize)]
struct Origin {
    version: u8,
    inhibited: bool,
    boot_id: String,
    parent: Identity,
}

impl Origin {
    fn parse(bytes: &[u8], current: &str) -> Result<Self, Error> {
        let origin: Self = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
        require(
            bytes.first() == Some(&b'{')
                && origin.version == 2
                && origin.inhibited
                && valid_boot(&origin.boot_id)
                && valid_boot(current)
                && origin.boot_id != current
                && !origin.parent.contains(&0),
        )?;
        Ok(origin)
    }

    fn authenticate(&self, bytes: &[u8], record: Record<'_>) -> Result<Vec<u8>, Error> {
        require(record.version == 2 && record.identity.is_some())?;
        let attempt = AttemptRecord {
            version: 1,
            boot_id: &record.boot_id,
            owner_uid: record.approval.plan.owner_uid,
            generation: record.approval.plan.generation,
            parent: record.parent,
            barrier_digest: Sha256::digest(bytes).into(),
        };
        // Recreate the exact producer bytes from fresh, pinned observations.
        // Only the old boot and cgroup pair belong to the historical kernel.
        // Their numbers confer no authority on a current cgroup.
        let expected = Record {
            boot_id: self.boot_id.clone(),
            parent: self.parent,
            ..record
        };
        require(expected.encode()? == bytes)?;
        serde_json::to_vec(&attempt).map_err(|_| Error::Approval)
    }
}

#[derive(Serialize)]
struct AttemptRecord<'a> {
    version: u8,
    boot_id: &'a str,
    owner_uid: u32,
    generation: u64,
    parent: Identity,
    barrier_digest: [u8; 32],
}

pub(super) struct Prior {
    held: File,
    bytes: Vec<u8>,
    origin: Origin,
    current: String,
}

impl Prior {
    pub(super) fn open(barrier: &Barrier) -> Result<Self, Error> {
        let current = boot()?;
        let (held, bytes) = barrier.previous()?;
        let origin = Origin::parse(&bytes, &current)?;
        Ok(Self {
            held,
            bytes,
            origin,
            current,
        })
    }

    pub(super) fn check(&self, barrier: &Barrier) -> Result<(), Error> {
        require(boot()? == self.current)?;
        barrier.verify(&self.held, &self.bytes)
    }

    pub(super) fn attempt(&self, record: Record<'_>) -> Result<Vec<u8>, Error> {
        require(record.boot_id == self.current)?;
        self.origin.authenticate(&self.bytes, record)
    }
}

#[cfg(test)]
mod tests;
