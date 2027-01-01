//! An operator may authorize one successor to the exact completed attempt.
use std::fs::File;
use std::io::{self, Write};

use palladium_firewall_guard::{Admission, Guard};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::engine::Endpoint;
use crate::linux::restore::completion::token;
use crate::linux::restore::podman::launch::acquisition::StoppedEvidence;
use crate::linux::restore::podman::launch::inspect_stopped;
use crate::linux::restore::podman::launch::proof::{Approval, binding, decode, encode};
use crate::linux::restore::podman::launch::reconcile::require_absent;
use crate::linux::restore::podman::launch::status::{self, Completion};
use crate::linux::restore::podman::origin::Mode;
use crate::linux::restore::record::boot_id;
use crate::linux::restore::{IntentStore, lease};
use crate::linux::store::{self, Assignment};
use crate::linux::{Error, GuardProfile, Plan, full_id};

const RECORD_LIMIT: u64 = 4096;

struct PinnedRecord {
    name: String,
    file: File,
    bytes: Vec<u8>,
}

impl PinnedRecord {
    fn open(store: &IntentStore, name: String) -> Result<Self, Error> {
        let file = store.completed(&name)?;
        let bytes = store::read(&file, RECORD_LIMIT)?;
        Ok(Self { name, file, bytes })
    }

    fn recheck(&self, store: &IntentStore) -> Result<(), Error> {
        store.recheck(&self.name, &self.file, RECORD_LIMIT, &self.bytes)
    }

    fn before_replace(&self, store: &IntentStore) -> Result<(), Error> {
        store.recheck_file(&self.name, &self.file, RECORD_LIMIT, &self.bytes)
    }
}

struct Predecessor {
    marker: PinnedRecord,
    result: PinnedRecord,
    completion: Completion,
    owner: u32,
    label: String,
    approval: Approval,
    acquisition: [u8; 32],
}

impl Predecessor {
    fn open(store: &IntentStore, staged: &Assignment) -> Result<Self, Error> {
        let plan = &staged.plan;
        if !matches!(plan.guard_profile, GuardProfile::Redundant) {
            return Err(Error::Pending);
        }
        let id = &plan.container_id;
        let marker = PinnedRecord::open(store, lease::marker(id))?;
        let result = PinnedRecord::open(store, format!("{id}.podman-result"))?;
        status::with_records(
            store,
            staged,
            Some(Mode::StopOnOwnerDeath),
            |completion, records| {
                let attempt = records()?;
                if !completion.has_restart_comparison() || encode(completion)? != result.bytes {
                    return Err(Error::Restore);
                }
                marker.recheck(store)?;
                result.recheck(store)?;
                let (approval, acquisition) = attempt.acquisition_binding()?;
                Ok(Self {
                    marker,
                    result,
                    completion: completion.clone(),
                    owner: attempt.controller.owner.pid,
                    label: attempt.label,
                    approval,
                    acquisition,
                })
            },
        )
    }

    fn proof(&self) -> [u8; 32] {
        Sha256::digest(&self.result.bytes).into()
    }

    fn permission_name(&self, plan: &Plan) -> String {
        format!("{}.podman-{}-restart", plan.container_id, self.label)
    }

    fn verify_acquisition(&self, store: &IntentStore, staged: &Assignment) -> Result<(), Error> {
        let current = binding(staged)?;
        if current != self.approval {
            return Err(Error::Approval);
        }
        let receipt = StoppedEvidence::pin(&store.directory, &staged.plan, current.persistent)?;
        if receipt.binding(&store.directory)? != self.acquisition {
            return Err(Error::ImageProvenance);
        }
        Ok(())
    }

    fn verify(
        &self,
        store: &IntentStore,
        staged: &Assignment,
        guard: &Guard,
        admission: &Admission,
    ) -> Result<(), Error> {
        self.completion
            .verify_program(admission.program_identity())?;
        require_absent(&self.completion, self.owner)?;
        guard.recheck_admission(admission)?;
        self.marker.recheck(store)?;
        self.result.recheck(store)?;
        self.verify_acquisition(store, staged)
    }

    fn stopped(
        &self,
        store: &IntentStore,
        staged: &Assignment,
        endpoint: &Endpoint,
        guard: &Guard,
        admission: &Admission,
    ) -> Result<(), Error> {
        self.verify(store, staged, guard, admission)?;
        inspect_stopped(
            &staged.plan,
            endpoint,
            Some(&self.completion),
            |_, _| Ok(()),
        )?;
        self.verify(store, staged, guard, admission)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    version: u8,
    boot: String,
    predecessor: [u8; 32],
    expires: u64,
}

impl Permit {
    fn current(&self, boot: &str, predecessor: [u8; 32], now: u64) -> bool {
        self.version == 1
            && self.boot == boot
            && self.predecessor == predecessor
            && now < self.expires
            && self.expires - now <= store::WINDOW_SECONDS
    }
}

pub(super) struct Successor {
    predecessor: Predecessor,
    permission: PinnedRecord,
    permit: Permit,
}

impl Successor {
    pub(super) fn open(
        store: &IntentStore,
        staged: &Assignment,
        boot: &str,
    ) -> Result<Option<Self>, Error> {
        if store
            .directory
            .absent(&lease::marker(&staged.plan.container_id))?
        {
            return Ok(None);
        }
        let predecessor = Predecessor::open(store, staged)?;
        let permission = PinnedRecord::open(store, predecessor.permission_name(&staged.plan))?;
        let permit: Permit = decode(&permission.bytes)?;
        if !permit.current(boot, predecessor.proof(), store::seconds()?) {
            return Err(Error::Pending);
        }
        Ok(Some(Self {
            predecessor,
            permission,
            permit,
        }))
    }

    pub(super) fn completion(&self) -> &Completion {
        &self.predecessor.completion
    }

    pub(super) fn proof(&self) -> [u8; 32] {
        self.predecessor.proof()
    }

    pub(super) fn verify(
        &self,
        store: &IntentStore,
        staged: &Assignment,
        guard: &Guard,
        admission: &Admission,
    ) -> Result<(), Error> {
        self.predecessor.verify(store, staged, guard, admission)?;
        self.permission.recheck(store)?;
        if !self
            .permit
            .current(&boot_id()?, self.proof(), store::seconds()?)
        {
            return Err(Error::Pending);
        }
        Ok(())
    }

    pub(super) fn before_attempt(
        &self,
        store: &IntentStore,
        staged: &Assignment,
    ) -> Result<(), Error> {
        // The atomic publisher now owns the new pending marker.
        self.predecessor.marker.before_replace(store)?;
        self.predecessor.result.recheck(store)?;
        self.permission.recheck(store)?;
        self.predecessor.verify_acquisition(store, staged)?;
        if !self
            .permit
            .current(&boot_id()?, self.proof(), store::seconds()?)
        {
            return Err(Error::Pending);
        }
        Ok(())
    }

    pub(super) fn before_result(&self, store: &IntentStore) -> Result<(), Error> {
        self.predecessor.result.before_replace(store)
    }
}

pub(crate) fn authorize(id: &str, boot: &str, preceding: &str) -> Result<(), Error> {
    if boot_id()? != boot || !full_id(preceding) {
        return Err(Error::Approval);
    }
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let staged = Assignment::open(id)?;
    let predecessor = Predecessor::open(&store, &staged)?;
    if token(&predecessor.result.bytes) != preceding {
        return Err(Error::Approval);
    }
    let endpoint = staged.plan.engine.endpoint()?;
    let guard = staged.plan.guard()?;
    let admission = guard.admit()?;
    predecessor.stopped(&store, &staged, &endpoint, &guard, &admission)?;
    let name = predecessor.permission_name(&staged.plan);
    let prior = if store.directory.absent(&name)? {
        None
    } else {
        Some(PinnedRecord::open(&store, name.clone())?)
    };
    let now = store::seconds()?;
    let permit = Permit {
        version: 1,
        boot: boot.to_owned(),
        predecessor: predecessor.proof(),
        expires: now
            .checked_add(store::WINDOW_SECONDS)
            .ok_or(Error::Approval)?,
    };
    let mut existing = false;
    if let Some(prior) = &prior {
        let recorded: Permit = decode(&prior.bytes)?;
        if recorded.version != permit.version
            || recorded.boot != permit.boot
            || recorded.predecessor != permit.predecessor
        {
            return Err(Error::Approval);
        }
        existing = recorded.current(boot, permit.predecessor, now);
    }
    if !existing {
        store.directory.publish_record(
            &name,
            &encode(&permit)?,
            prior.is_some(),
            || {
                if let Some(prior) = &prior {
                    prior.before_replace(&store)?;
                }
                predecessor.stopped(&store, &staged, &endpoint, &guard, &admission)
            },
            || store.directory.sync(),
        )?;
    }
    writeln!(
        io::stdout().lock(),
        "podman_restart_authorized Start the installed unit explicitly."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_requires_the_same_boot_and_predecessor_within_its_window() {
        let permit = Permit {
            version: 1,
            boot: "same-boot".into(),
            predecessor: [7; 32],
            expires: 5 + store::WINDOW_SECONDS,
        };
        assert!(permit.current("same-boot", [7; 32], 5));
        assert!(!permit.current("other-boot", [7; 32], 5));
        assert!(!permit.current("same-boot", [8; 32], 5));
        assert!(!permit.current("same-boot", [7; 32], 4));
        assert!(!permit.current("same-boot", [7; 32], permit.expires));
    }
}
