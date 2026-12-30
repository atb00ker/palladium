//! Live init checks shared with the supervisor. The status command reads
//! completed records only and never acquires the launch lease.
use std::io::{self, Write};

use palladium_firewall_guard::Guard;
use serde_json::Value;

use crate::linux::engine::Endpoint;
use crate::linux::restore::podman::launch::local;
use crate::linux::restore::podman::launch::phases::{Journal, Receipt};
use crate::linux::restore::podman::launch::proof::{binding, decode};
use crate::linux::restore::{IntentStore, lease, pidfd};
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

pub(super) fn running(plan: &Plan, receipt: &Receipt, socket: &Endpoint) -> Result<Value, Error> {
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

fn check_process(plan: &Plan, receipt: &Receipt, pid: u32) -> Result<(), Error> {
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
        store.recheck(&marker, &file, 4096, &bytes)?;
        store.recheck(&result, &outcome, 4096, &raw)?;
        Ok(controller)
    };
    let controller = records()?;
    let socket = plan.engine.endpoint().map_err(|_| INIT)?;
    verify_live(
        plan,
        &receipt,
        &socket,
        &plan.guard()?,
        || controller.completed(id, receipt.monitor),
        || records().map(|_| ()),
    )
}

fn stable(
    check: impl Fn() -> Result<Value, Error>,
    guard: impl Fn() -> Result<u64, Error>,
    records: impl FnOnce() -> Result<(), Error>,
) -> Result<Value, Error> {
    check().map_err(|_| INIT)?;
    let observed = guard().map_err(|_| GUARD)?;
    let last = check().map_err(|_| INIT)?;
    if guard().map_err(|_| GUARD)? != observed {
        return Err(GUARD);
    }
    records()?;
    Ok(last)
}

pub(super) fn verify_live(
    plan: &Plan,
    receipt: &Receipt,
    socket: &Endpoint,
    guard: &Guard,
    controller: impl Fn() -> Result<(), Error>,
    records: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let pid = u32::try_from(receipt.process[0])
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or(INIT)?;
    let init = pidfd::pin(pid).map_err(|_| INIT)?;
    let monitor = pidfd::pin(receipt.monitor.pid).map_err(|_| INIT)?;
    let last = stable(
        || {
            let record = running(plan, receipt, socket)?;
            controller()?;
            check_process(plan, receipt, pid)?;
            pidfd::alive(&init)?;
            pidfd::alive(&monitor)?;
            Ok(record)
        },
        || Ok(guard.verify_podman_init(receipt.process[2])?),
        records,
    )?;
    receipt.running(plan, &last).map_err(|_| INIT)?;
    pidfd::alive(&init).map_err(|_| INIT)?;
    pidfd::alive(&monitor).map_err(|_| INIT)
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
    fn inconsistent_observations_leave_only_a_pending_result() {
        use crate::linux::restore::tests::TestDirectory;
        use std::cell::RefCell;

        let expected = ["live", "guard", "live", "guard", "records"];
        for fail_at in 0..=expected.len() {
            let root = TestDirectory::new();
            let directory = root.protected();
            directory
                .publish("test.attempt", b"original", || Ok(()))
                .unwrap();
            let calls = RefCell::new(Vec::new());
            let step = |kind| {
                let mut calls = calls.borrow_mut();
                calls.push(kind);
                if fail_at == calls.len() {
                    return Err(Error::Approval);
                }
                Ok(())
            };
            let name = "test.podman-result";
            let result = directory.publish(name, b"receipt", || {
                stable(
                    || step("live").map(|_| Value::Null),
                    || step("guard").map(|_| 91),
                    || step("records"),
                )
                .map(|_| ())
            });
            assert_eq!(
                std::fs::read(root.0.join("test.attempt")).unwrap(),
                b"original"
            );
            assert_eq!(result.is_ok(), fail_at == 0);
            assert_eq!(directory.absent(name).unwrap(), fail_at != 0);
            assert_eq!(
                directory.absent(".test.podman-result.pending").unwrap(),
                fail_at == 0
            );
            if fail_at == 0 {
                assert_eq!(*calls.borrow(), expected);
            }
        }
    }

    #[test]
    fn changed_program_id_fails_even_when_both_guard_checks_succeed() {
        let program = std::cell::Cell::new(91);
        let result = stable(
            || Ok(Value::Null),
            || Ok(program.replace(92)),
            || panic!("a changed program cannot reach the final record checks"),
        );
        assert!(matches!(
            result,
            Err(Error::Observation("guard_unverified"))
        ));
    }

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
