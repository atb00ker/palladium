//! Live init checks shared with the supervisor. The status command reads
//! completed records only and never acquires the launch lease.
use std::cell::OnceCell;
use std::io::{self, Write};

use palladium_firewall_guard::{Guard, ProgramIdentity};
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
const FRESHNESS_SECONDS: u64 = 15;

fn matches_image_network(plan: &Plan, record: &Value) -> bool {
    record["Image"]
        .as_str()
        .is_some_and(|image| image.strip_prefix("sha256:").unwrap_or(image) == plan.image_id)
        && record["NetworkSettings"]["Networks"]
            .as_object()
            .is_some_and(|networks| networks.len() == 1 && networks.contains_key(&plan.network))
}

pub(super) fn running_start(
    plan: &Plan,
    receipt: &Receipt,
    socket: &Endpoint,
) -> Result<OnceCell<String>, Error> {
    let (local, remote) = running_records(plan, receipt, socket)?;
    let start = OnceCell::new();
    observe_start(&start, &local, &remote)?;
    Ok(start)
}

pub(super) fn verify_running(
    plan: &Plan,
    receipt: &Receipt,
    socket: &Endpoint,
    start: &OnceCell<String>,
) -> Result<Value, Error> {
    checked_binding(
        start,
        running_records(plan, receipt, socket)?,
        |started_at| {
            plan.verify_podman_running(receipt.process[0], started_at, socket.identity())?;
            socket.recheck()
        },
    )
}

fn running_records(
    plan: &Plan,
    receipt: &Receipt,
    socket: &Endpoint,
) -> Result<(Value, Value), Error> {
    let remote = plan.record(socket)?;
    let local = local(plan)?;
    for record in [&local, &remote] {
        if !matches_image_network(plan, record) {
            return Err(Error::Engine);
        }
        receipt.running(plan, record)?;
    }
    socket.recheck()?;
    Ok((local, remote))
}

fn observe_start<'a>(
    original: &OnceCell<String>,
    local: &Value,
    remote: &'a Value,
) -> Result<&'a str, Error> {
    let started_at = remote["State"]["StartedAt"].as_str().ok_or(INIT)?;
    if local["State"]["StartedAt"] != started_at
        || !(1..=64).contains(&started_at.len())
        || started_at.starts_with("0001-")
        || original.get_or_init(|| started_at.to_owned()) != started_at
    {
        return Err(INIT);
    }
    Ok(started_at)
}

fn checked_binding(
    start: &OnceCell<String>,
    (local, remote): (Value, Value),
    verify: impl FnOnce(&str) -> Result<(), Error>,
) -> Result<Value, Error> {
    verify(observe_start(start, &local, &remote)?)?;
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
    let start = OnceCell::new();
    verify_live(
        plan,
        &receipt,
        &plan.guard()?,
        None,
        || verify_running(plan, &receipt, &socket, &start),
        || controller.completed(id, receipt.monitor),
        || {
            records()?;
            socket.recheck().map_err(|_| INIT)
        },
    )
}

fn stable<T: Eq>(
    check: impl Fn() -> Result<Value, Error>,
    guard: impl Fn() -> Result<T, Error>,
    expected: Option<T>,
    records: impl FnOnce() -> Result<(), Error>,
) -> Result<Value, Error> {
    check().map_err(|_| INIT)?;
    let observed = guard().map_err(|_| GUARD)?;
    if expected.is_some_and(|expected| expected != observed) {
        return Err(GUARD);
    }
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
    guard: &Guard,
    program: Option<ProgramIdentity>,
    inspect: impl Fn() -> Result<Value, Error>,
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
            let record = inspect()?;
            controller()?;
            check_process(plan, receipt, pid)?;
            pidfd::alive(&init)?;
            pidfd::alive(&monitor)?;
            Ok(record)
        },
        || Ok(guard.verify_podman_init(receipt.process[2])?),
        program,
        records,
    )?;
    receipt.running(plan, &last).map_err(|_| INIT)?;
    pidfd::alive(&init).map_err(|_| INIT)?;
    pidfd::alive(&monitor).map_err(|_| INIT)
}

fn observe_fresh(
    mut clock: impl FnMut() -> Result<u64, Error>,
    read: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let started = clock();
    // Preserve the original observation error even if the first clock read failed.
    read().map_err(|error| match error {
        Error::Pending => Error::Observation("busy"),
        Error::Observation(_) => error,
        _ => RECORDS,
    })?;
    let started = started.map_err(|_| INIT)?;
    let deadline = started.checked_add(FRESHNESS_SECONDS).ok_or(INIT)?;
    let finished = clock().map_err(|_| INIT)?;
    if finished < started || finished >= deadline {
        return Err(INIT);
    }
    Ok(())
}

pub(crate) fn report(id: &str) -> Result<(), Error> {
    observe_fresh(store::seconds, || {
        let store = IntentStore::existing(IntentStore::directory()?, id)?;
        let staged = Assignment::open(id)?;
        observe(&store, &staged)
    })?;
    writeln!(
        io::stdout().lock(),
        "init_guard_observed Current binding, init and effective egress matched during inspection. No launch authorized."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::linux::fixture;

    #[test]
    fn freshness_covers_the_entire_read_and_expires_at_the_deadline() {
        use std::cell::Cell;

        for (finished, fresh) in [
            (100, true),
            (114, true),
            (115, false),
            (116, false),
            (99, false),
        ] {
            let clock = Cell::new(100);
            let reads = Cell::new(0);
            let result = observe_fresh(
                || {
                    reads.set(reads.get() + 1);
                    Ok(clock.get())
                },
                || {
                    assert_eq!(reads.get(), 1);
                    // Time spent in the original observations counts against one window.
                    clock.set(finished);
                    Ok(())
                },
            );
            assert_eq!(reads.get(), 2);
            if fresh {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::Observation("init_unverified"))));
            }
        }
    }

    #[test]
    fn freshness_rejects_invalid_clocks_and_deadline_overflow() {
        for samples in [
            [Err(Error::Approval), Ok(100)],
            [Ok(100), Err(Error::Approval)],
            [Ok(u64::MAX - 14), Ok(u64::MAX)],
        ] {
            let mut clock = samples.into_iter();
            let result = observe_fresh(|| clock.next().unwrap(), || Ok(()));
            assert!(matches!(result, Err(Error::Observation("init_unverified"))));
        }
    }

    #[test]
    fn observation_errors_keep_precedence_over_clock_errors() {
        use std::cell::Cell;

        for (error, expected) in [
            (Error::Pending, "busy"),
            (Error::Approval, "records_unverified"),
            (GUARD, "guard_unverified"),
            (INIT, "init_unverified"),
        ] {
            let reads = Cell::new(0);
            let result = observe_fresh(
                || {
                    reads.set(reads.get() + 1);
                    Err(Error::Approval)
                },
                || Err(error),
            );
            assert!(matches!(result, Err(Error::Observation(code)) if code == expected));
            assert_eq!(reads.get(), 1);
        }
    }

    #[test]
    fn inconsistent_observations_leave_only_a_pending_result() {
        use crate::linux::restore::podman::launch::check_deadline;
        use crate::linux::restore::tests::TestDirectory;
        use std::cell::RefCell;

        let expected = [
            "inspect", "binding", "init", "guard", "inspect", "binding", "init", "guard",
            "records", "deadline",
        ];
        let started_at = "2026-01-01T00:00:00Z";
        let sample = json!({"State":{"StartedAt":started_at}});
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
            let start = OnceCell::from(started_at.to_owned());
            let name = "test.podman-result";
            let result = directory.publish(name, b"receipt", || {
                stable(
                    || {
                        step("inspect")?;
                        let record = checked_binding(
                            &start,
                            (sample.clone(), sample.clone()),
                            |observed| {
                                assert_eq!(observed, started_at);
                                step("binding")
                            },
                        )?;
                        step("init")?;
                        Ok(record)
                    },
                    || step("guard").map(|_| 91),
                    Some(91),
                    || step("records"),
                )?;
                let deadline = 9;
                let now = if fail_at == expected.len() {
                    deadline
                } else {
                    deadline - 1
                };
                calls.borrow_mut().push("deadline");
                check_deadline(now, deadline)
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
            let completed = if fail_at == 0 {
                expected.len()
            } else {
                fail_at
            };
            assert_eq!(calls.borrow().as_slice(), &expected[..completed]);
            if fail_at == expected.len() {
                assert!(matches!(result, Err(Error::Pending)));
            }
        }
    }

    #[test]
    fn admitted_program_must_match_both_guard_samples_before_records() {
        use std::cell::{Cell, RefCell};

        let allowed = ["init", "guard", "init", "guard", "records"];
        for (expected, programs, accepted, steps) in [
            (Some(91), [91, 91], true, &allowed[..]),
            (Some(91), [92, 92], false, &allowed[..2]),
            (Some(91), [91, 92], false, &allowed[..4]),
            (None, [92, 92], true, &allowed[..]),
        ] {
            let calls = RefCell::new(Vec::new());
            let sample = Cell::new(0);
            let result = stable(
                || {
                    calls.borrow_mut().push("init");
                    Ok(Value::Null)
                },
                || {
                    calls.borrow_mut().push("guard");
                    let index = sample.get();
                    sample.set(index + 1);
                    Ok(programs[index])
                },
                expected,
                || {
                    calls.borrow_mut().push("records");
                    Ok(())
                },
            );
            if accepted {
                assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Observation("guard_unverified"))
                ));
            }
            assert_eq!(calls.borrow().as_slice(), steps);
        }
    }

    #[test]
    fn changed_program_id_fails_even_when_both_guard_checks_succeed() {
        let program = std::cell::Cell::new(91);
        let result = stable(
            || Ok(Value::Null),
            || Ok(program.replace(92)),
            None,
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

    #[test]
    fn start_stamp_must_match_local_remote_and_both_samples() {
        let read = |stamp| json!({"State":{"StartedAt":stamp}});
        let zero = read("0001-01-01T00:00:00Z");
        let first = read("2026-01-01T00:00:00Z");
        let later = read("2026-01-01T00:00:01Z");
        let seen = OnceCell::new();
        assert!(observe_start(&seen, &zero, &zero).is_err());
        assert!(observe_start(&seen, &Value::Null, &first).is_err());
        assert!(observe_start(&seen, &first, &later).is_err());
        assert!(seen.get().is_none());
        assert_eq!(
            observe_start(&seen, &first, &first).unwrap(),
            "2026-01-01T00:00:00Z"
        );
        assert!(
            checked_binding(&seen, (later.clone(), later), |_| {
                panic!("a changed start stamp must not reach the inventory verifier")
            })
            .is_err()
        );
        assert!(observe_start(&seen, &first, &first).is_ok());
    }
}
