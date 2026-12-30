//! Observe one completed launch. This never borrows the active supervisor's
//! authority, changes an attempt, or treats a stopped subject as eligible.
use std::io::{self, Write};

use serde_json::Value;

use crate::linux::engine::Endpoint;
use crate::linux::restore::podman::launch::local;
use crate::linux::restore::podman::launch::phases::{Journal, Receipt};
use crate::linux::restore::podman::launch::proof::{binding, decode};
use crate::linux::restore::podman::origin::{self, Controller};
use crate::linux::restore::{IntentStore, lease};
use crate::linux::store::{self, Assignment, RestoreDirectory};
use crate::linux::{Engine, Error, Plan};

const RECORDS: Error = Error::Observation("records_unverified");
const INIT: Error = Error::Observation("init_unverified");
const GUARD: Error = Error::Observation("guard_unverified");

fn matches_image_network(plan: &Plan, record: &Value) -> bool {
    record["Image"]
        .as_str()
        .is_some_and(|image| image.strip_prefix("sha256:").unwrap_or(image) == plan.image_id)
        && record["NetworkSettings"]["Networks"]
            .as_object()
            .is_some_and(|networks| networks.len() == 1 && networks.contains_key(&plan.network))
}

fn running(plan: &Plan, receipt: &Receipt, socket: &Endpoint) -> Result<Value, Error> {
    let remote = plan.record(socket)?;
    for record in [&local(plan)?, &remote] {
        if !matches_image_network(plan, record) {
            return Err(Error::Engine);
        }
        receipt.running(plan, record)?;
    }
    socket.recheck()?;
    Ok(remote)
}

fn check_process(
    plan: &Plan,
    receipt: &Receipt,
    controller: &Controller,
    pid: u32,
) -> Result<(), Error> {
    controller.completed(&plan.container_id, receipt.monitor)?;
    let (bundle, config) = plan.config()?;
    if config != receipt.config {
        return Err(Error::Isolation);
    }
    plan.isolate(&bundle)?;
    plan.expected(&plan.slice(), &plan.bundle())
        .verify_init_privileges(pid)?;
    Ok(())
}

fn observe(store: &IntentStore, staged: &Assignment) -> Result<(), Error> {
    let plan = &staged.plan;
    let id = &plan.container_id;
    if plan.engine != Engine::Podman {
        return Err(RECORDS);
    }
    let directory = RestoreDirectory::open(store::ROOT)?;
    let journal = Journal::new(&directory, id);
    let marker = lease::marker(id);
    let file = store.completed(&marker)?;
    let bytes = store::read(&file, 4096)?;
    let result = format!("{id}.podman-result");
    let outcome = store.completed(&result)?;
    let raw = store::read(&outcome, 4096)?;
    let receipt: Receipt = decode(&raw)?;
    let records = || {
        let controller = receipt
            .client
            .completed(&file, &bytes, plan, binding(staged)?)?;
        if journal.outcome(receipt.client)? != receipt {
            return Err(RECORDS);
        }
        for phase in ["armed", "created", "started"] {
            if !directory.absent(&format!(".{id}.{phase}.pending"))? {
                return Err(RECORDS);
            }
        }
        store.recheck(&marker, &file, 4096, &bytes)?;
        store.recheck(&result, &outcome, 4096, &raw)?;
        Ok(controller)
    };
    let controller = records()?;
    let pid = u32::try_from(receipt.process[0])
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or(INIT)?;
    let init = origin::pin(pid).map_err(|_| INIT)?;
    let monitor = origin::pin(receipt.monitor.pid).map_err(|_| INIT)?;
    let socket = plan.engine.endpoint().map_err(|_| INIT)?;
    let check = || -> Result<Value, Error> {
        let record = running(plan, &receipt, &socket)?;
        check_process(plan, &receipt, &controller, pid)?;
        origin::alive(&init)?;
        origin::alive(&monitor)?;
        Ok(record)
    };
    check().map_err(|_| INIT)?;
    let guard = plan.guard()?;
    let inspect_guard = || {
        guard
            .verify_podman_init(receipt.process[2])
            .map_err(|_| GUARD)
    };
    let observed = inspect_guard()?;
    let last = check().map_err(|_| INIT)?;
    if inspect_guard()? != observed {
        return Err(GUARD);
    }
    records()?;
    receipt.running(plan, &last).map_err(|_| INIT)?;
    origin::alive(&init).map_err(|_| INIT)?;
    origin::alive(&monitor).map_err(|_| INIT)
}

pub(crate) fn report(id: &str) -> Result<(), Error> {
    let read = || {
        let store = IntentStore::existing(IntentStore::directory()?, id)?;
        let staged = Assignment::open(id)?;
        observe(&store, &staged)
    };
    read().map_err(|error| match error {
        Error::Pending => Error::Observation("busy"),
        Error::Observation(_) => error,
        _ => RECORDS,
    })?;
    writeln!(
        io::stdout().lock(),
        "init_guard_observed Current init and effective egress matched during inspection. No launch authorized."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::linux::fixture;

    #[test]
    fn exact_image_and_single_network_only() {
        let plan = fixture(Engine::Podman);
        let mut record =
            json!({"Image":plan.image_id,"NetworkSettings":{"Networks":{&plan.network:{}}}});
        assert!(matches_image_network(&plan, &record));
        record["Image"] = json!(format!("sha256:{}", plan.image_id));
        assert!(matches_image_network(&plan, &record));
        record["NetworkSettings"]["Networks"]["other"] = json!({});
        assert!(!matches_image_network(&plan, &record));
        record["NetworkSettings"]["Networks"] = json!({"different":{}});
        assert!(!matches_image_network(&plan, &record));
        record["NetworkSettings"]["Networks"] = json!({&plan.network:{}});
        record["Image"] = json!("d".repeat(64));
        assert!(!matches_image_network(&plan, &record));
    }
}
