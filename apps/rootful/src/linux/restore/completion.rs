//! The protected attempt name persists through both Docker states. An older
//! adapter sees the barrier, but cannot interpret the newer records.
use std::fs::File;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::linux::restore::lease::{approval, marker};
use crate::linux::restore::record::{MAX_RECORD, Record};
use crate::linux::restore::{IntentStore, Seal};
use crate::linux::{Error, Plan, full_id, store};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    id: String,
    after: Option<String>,
}

impl Request {
    pub(crate) fn new(id: &str, after: &str) -> Result<Self, Error> {
        let request = Self {
            id: id.into(),
            after: (after != "initial").then(|| after.into()),
        };
        request.validate()?;
        Ok(request)
    }

    fn validate(&self) -> Result<(), Error> {
        if !full_id(&self.id)
            || self.id.bytes().all(|byte| byte == b'0')
            || self.after.as_deref().is_some_and(|token| !full_id(token))
        {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(super) fn initial(&self) -> Result<(), Error> {
        if self.after.is_some() {
            return Err(Error::Approval);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Running,
    Exited,
}

impl Outcome {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Exited => "exited",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResultRecord {
    pub(super) outcome: Outcome,
    pub(super) receipt: [u8; 32],
    pub(super) approval: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    version: u8,
    pub(super) attempt: Record,
    pub(super) request: Request,
    pub(super) completed: Option<ResultRecord>,
}

impl Envelope {
    pub(super) fn active(attempt: Record, request: Request) -> Self {
        Self {
            version: 2,
            attempt,
            request,
            completed: None,
        }
    }

    pub(super) fn bytes(&self) -> Result<Vec<u8>, Error> {
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Approval)?;
        if bytes.len() as u64 > MAX_RECORD {
            return Err(Error::Approval);
        }
        Ok(bytes)
    }

    pub(super) fn parse(id: &str, bytes: &[u8]) -> Result<Self, Error> {
        let state: Self = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
        state.request.validate()?;
        state.attempt.validate(id)?;
        if state.version != 2
            || state.bytes()? != bytes
            || state
                .completed
                .as_ref()
                .is_some_and(|result| result.receipt == [0; 32] || result.approval == [0; 32])
        {
            return Err(Error::Approval);
        }
        Ok(state)
    }

    pub(super) fn live(id: &str, file: &File, digest: [u8; 32]) -> Result<Self, Error> {
        let bytes = store::read(file, MAX_RECORD)?;
        let state = Self::parse(id, &bytes)?;
        if state.completed.is_some()
            || !state.attempt.same_boot()?
            || <[u8; 32]>::from(Sha256::digest(&bytes)) != digest
        {
            return Err(Error::Approval);
        }
        Ok(state)
    }
}

pub(super) fn token(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) struct Completed {
    file: File,
    bytes: Vec<u8>,
    state: Envelope,
}

impl Completed {
    pub(super) fn read(store: &IntentStore, id: &str) -> Result<Option<Self>, Error> {
        let name = marker(id);
        if !store.directory.absent(&format!(".{name}.pending"))? {
            return Err(Error::Pending);
        }
        if store.directory.absent(&name)? {
            return Ok(None);
        }
        let file = store.completed(&name)?;
        let bytes = store::read(&file, MAX_RECORD)?;
        let state = Envelope::parse(id, &bytes).map_err(|_| Error::Pending)?;
        if state.completed.is_none() {
            return Err(Error::Pending);
        }
        Ok(Some(Self { file, bytes, state }))
    }

    pub(super) fn recheck(&self, store: &IntentStore, id: &str) -> Result<(), Error> {
        store.recheck(&marker(id), &self.file, MAX_RECORD, &self.bytes)
    }

    pub(super) fn before_replace(&self, store: &IntentStore, id: &str) -> Result<(), Error> {
        store.recheck_file(&marker(id), &self.file, MAX_RECORD, &self.bytes)?;
        self.check_approval(approval(&store.directory, id, &self.state.attempt)?)
    }

    pub(super) fn check_approval(&self, observed: [u8; 32]) -> Result<(), Error> {
        if self.state.completed.as_ref().map(|value| value.approval) != Some(observed) {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(super) fn approve(
        &self,
        store: &IntentStore,
        plan: &Plan,
        digest: [u8; 32],
        seal: &Seal,
    ) -> Result<(), Error> {
        self.approve_synced(store, plan, digest, seal, || store.directory.sync())
    }

    pub(super) fn approve_synced(
        &self,
        store: &IntentStore,
        plan: &Plan,
        digest: [u8; 32],
        seal: &Seal,
        sync_directory: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let id = &plan.container_id;
        self.state.attempt.check(plan, digest, seal)?;
        let check = || {
            self.recheck(store, id)?;
            seal.recheck(store)?;
            self.check_approval(approval(&store.directory, id, &self.state.attempt)?)
        };
        check()?;
        self.file.sync_all()?;
        sync_directory()?;
        check()
    }

    pub(super) fn successor(&self, request: &Request) -> Result<Option<Outcome>, Error> {
        if &self.state.request == request {
            return Ok(self.state.completed.as_ref().map(|value| value.outcome));
        }
        let predecessor = token(&self.bytes);
        if self.state.request.id == request.id
            || request.after.as_deref() != Some(predecessor.as_str())
        {
            return Err(Error::Approval);
        }
        Ok(None)
    }
}
