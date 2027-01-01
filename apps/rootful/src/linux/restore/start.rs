use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;

use palladium_firewall_guard::Error as GuardError;
use rustix::fs::OFlags;
use serde_json::Value;

use crate::linux::restore::completion::{Completed, Envelope, Outcome, Request};
use crate::linux::restore::lease::Attempt;
use crate::linux::restore::record::Record;
use crate::linux::restore::{Intent, IntentStore, pidfd};
use crate::linux::store::{self, Assignment};
use crate::linux::{Error, Plan};

enum Observation<T> {
    Running { handle: T, record: Value },
    Exited,
}

impl<T> Observation<T> {
    fn finish(
        self,
        read: impl FnOnce() -> Result<Value, Error>,
        placement: impl Fn(&T) -> Result<(), Error>,
        guard: impl FnOnce() -> Result<(), Error>,
        receipt: impl FnOnce() -> Result<(), Error>,
        release: impl FnOnce(Outcome, Option<&T>) -> Result<(), Error>,
    ) -> Result<Outcome, Error> {
        let (outcome, handle) = match &self {
            Self::Running { handle, record } => {
                if read()? != *record {
                    return Err(Error::Runtime);
                }
                placement(handle)?;
                guard()?;
                receipt()?;
                placement(handle)?;
                (Outcome::Running, Some(handle))
            }
            Self::Exited => {
                receipt()?;
                (Outcome::Exited, None)
            }
        };
        // Keep the original process handle through completion publication.
        release(outcome, handle)?;
        Ok(outcome)
    }
}

fn started(state: &Value) -> Result<&str, Error> {
    state["StartedAt"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(Error::Runtime)
}

fn outcome(state: &Value, before: &str, pid: u64) -> Result<Outcome, Error> {
    let after = started(state)?;
    if after == before
        || after.starts_with("0001-")
        || state["Restarting"] != false
        || state["Paused"] != false
        || state["Dead"] != false
        || state["OOMKilled"] != false
        || state["Error"] != ""
        || pid <= 1
    {
        return Err(Error::Runtime);
    }
    match state["Status"].as_str() {
        Some("running") if state["Running"] == true && state["Pid"] == pid => Ok(Outcome::Running),
        Some("exited")
            if state["Running"] == false
                && state["Pid"] == 0
                && state["ExitCode"] == 0
                && state["FinishedAt"]
                    .as_str()
                    .is_some_and(|time| !time.is_empty() && !time.starts_with("0001-")) =>
        {
            Ok(Outcome::Exited)
        }
        _ => Err(Error::Runtime),
    }
}

fn observe<T>(
    mut read: impl FnMut() -> Result<Value, Error>,
    before: &str,
    pid: u64,
    pin: impl FnOnce() -> Result<T, Error>,
    placement: impl Fn(&T) -> Result<(), Error>,
    guard: impl FnOnce() -> Result<(), Error>,
) -> Result<Observation<T>, Error> {
    let record = read()?;
    let state = &record["State"];
    if outcome(state, before, pid)? == Outcome::Exited {
        return Ok(Observation::Exited);
    }
    // A short-lived init may disappear before we can pin it or open /proc.
    // Only this initial absence permits a clean exit observation.
    let mut exited = || {
        let final_record = read()?;
        let state_after = &final_record["State"];
        if started(state_after)? != started(state)?
            || outcome(state_after, before, pid)? != Outcome::Exited
        {
            return Err(Error::Placement);
        }
        Ok(Observation::Exited)
    };
    let handle = match pin() {
        Err(Error::Io(source))
            if source.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) =>
        {
            return exited();
        }
        other => other?,
    };
    match placement(&handle) {
        Err(Error::Io(source)) if source.kind() == io::ErrorKind::NotFound => return exited(),
        other => other?,
    }
    guard()?;
    if read()? != record {
        return Err(Error::Runtime);
    }
    placement(&handle)?;
    Ok(Observation::Running { handle, record })
}

impl Plan {
    fn running_identity(&self, [pid, process, scope]: [u64; 3]) -> Result<(), Error> {
        let path = format!("/{}/docker-{}.scope", self.slice(), self.container_id);
        let proc = format!("/proc/{pid}");
        let directory = || store::open(&proc, OFlags::PATH | OFlags::DIRECTORY);
        let pinned = directory()?;
        let cgroup = store::open(
            &format!("/sys/fs/cgroup{path}"),
            OFlags::PATH | OFlags::DIRECTORY,
        )?;
        if pinned.metadata()?.ino() != process
            || cgroup.metadata()?.ino() != scope
            || std::fs::read_to_string(format!("{proc}/cgroup"))? != format!("0::{path}\n")
            || store::identity(&directory()?)? != store::identity(&pinned)?
        {
            return Err(Error::Placement);
        }
        Ok(())
    }
}

impl Assignment {
    pub(crate) fn supervised_start(self, request: Request) -> Result<(), Error> {
        let guard = self.plan.guard()?;
        let id = self.plan.container_id.clone();
        let store = IntentStore::existing(IntentStore::directory()?, &id)?;
        let enrollment = store.completed(&store.assignment)?;
        let bytes = self.bytes()?;
        store.recheck(
            &store.assignment,
            &enrollment,
            store::MAX_ASSIGNMENT,
            &bytes,
        )?;
        let predecessor = Completed::read(&store, &id)?;
        let seal = store.read_seal(&self.plan, self.digest())?;
        if let Some(prior) = &predecessor {
            prior.approve(&store, &self.plan, self.digest(), &seal)?;
            store.recheck(
                &store.assignment,
                &enrollment,
                store::MAX_ASSIGNMENT,
                &bytes,
            )?;
            if let Some(outcome) = prior.successor(&request)? {
                let _ = writeln!(io::stdout().lock(), "replayed {}", outcome.name());
                return Ok(());
            }
        } else {
            request.initial()?;
        }
        let socket = self.restore_endpoint()?;
        let prior = self.plan.inspect_at(&socket)?;
        let before = started(&prior["State"])?;
        if seal.intent != Intent::current(&self.plan, self.digest(), &socket, seal.intent.version)?
        {
            return Err(Error::Restore);
        }
        seal.recheck(&store)?;
        let admission = guard.admit()?;
        let program = admission.program_identity().ok_or(GuardError::Mismatch)?;
        self.plan.verify_image_repository()?;
        self.recheck()?;
        self.require_idle()?;
        let record = Record::new(&self.plan, self.digest(), &seal)?;
        let attempt = Attempt::begin(
            &store,
            &id,
            self.identity()?,
            Envelope::active(record, request),
            predecessor.as_ref(),
        )?;
        // Never unlink an unresolved attempt on drop. A timeout does not cancel
        // the engine's work, and a later callback must fail after the owner dies.
        let result = (|| {
            store.recheck(
                &store.assignment,
                &enrollment,
                store::MAX_ASSIGNMENT,
                &bytes,
            )?;
            seal.recheck(&store)?;
            self.recheck()?;
            guard.recheck_admission(&admission)?;
            self.arm(socket.identity(), Some(attempt.lease))?;
            drop(admission);
            drop(self);
            socket.start(&id)?;
            let current = Self::open(&id)?;
            let (receipt, receipt_digest) = current.consume_receipt("started")?;
            if receipt.lease != Some(attempt.lease)
                || receipt.config.is_none()
                || current.bytes()? != bytes
            {
                return Err(Error::Approval);
            }
            current.require_idle()?;
            let process = receipt.process.ok_or(Error::Placement)?;
            let plan = current.release();
            let inspect = || plan.record(&socket);
            let placement = |handle: &rustix::fd::OwnedFd| {
                plan.running_identity(process)?;
                pidfd::alive(handle)
            };
            let effective_guard = || {
                if guard.docker_init_program(process[2])? != program {
                    return Err(GuardError::Mismatch.into());
                }
                Ok(())
            };
            let observation = observe(
                inspect,
                before,
                process[0],
                || pidfd::pin(u32::try_from(process[0]).map_err(|_| Error::Placement)?),
                placement,
                effective_guard,
            )?;
            guard.verify_program(program)?;
            socket.recheck()?;
            store.recheck(
                &store.assignment,
                &enrollment,
                store::MAX_ASSIGNMENT,
                &bytes,
            )?;
            seal.recheck(&store)?;
            let current = Self::open(&id)?;
            current.require_idle()?;
            observation.finish(
                inspect,
                placement,
                effective_guard,
                || receipt.check(&current),
                |outcome, handle| {
                    attempt.finish(&store, &id, outcome, receipt_digest, || {
                        if let Some(handle) = handle {
                            placement(handle)?;
                            effective_guard()?;
                            placement(handle)?;
                        } else {
                            guard.verify_program(program)?;
                        }
                        receipt.check(&current)
                    })
                },
            )
        })();
        let outcome = result.map_err(|_: Error| Error::Pending)?;
        let _ = writeln!(io::stdout().lock(), "{}", outcome.name());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::{Cell, RefCell};

    use serde_json::json;

    const BEFORE: &str = "2026-01-01T00:00:00Z";

    fn running() -> Value {
        json!({"Status":"running","Running":true,"Pid":33,"StartedAt":"2026-01-02T00:00:00Z",
            "Restarting":false,"Paused":false,"Dead":false,"OOMKilled":false,"Error":""})
    }

    fn finished() -> Value {
        let mut state = running();
        state["Status"] = json!("exited");
        state["Running"] = json!(false);
        state["Pid"] = json!(0);
        state["ExitCode"] = json!(0);
        state["FinishedAt"] = json!("2026-01-02T00:00:01Z");
        state
    }

    #[test]
    fn running_brackets_child_guard_with_same_record_and_live_placement() {
        let events = RefCell::new(Vec::new());
        let result = observe(
            || {
                events.borrow_mut().push("inspect");
                Ok(json!({"State":running()}))
            },
            BEFORE,
            33,
            || {
                events.borrow_mut().push("pin");
                Ok(55)
            },
            |handle| {
                assert_eq!(*handle, 55);
                events.borrow_mut().push("live");
                Ok(())
            },
            || {
                events.borrow_mut().push("guard");
                Ok(())
            },
        );
        assert!(matches!(
            result.unwrap(),
            Observation::Running { handle: 55, .. }
        ));
        assert_eq!(
            *events.borrow(),
            ["inspect", "pin", "live", "guard", "inspect", "live"]
        );
    }

    #[test]
    fn guard_or_final_identity_loss_never_falls_back_to_exit() {
        let missing = || Error::Io(io::Error::from(io::ErrorKind::NotFound));
        for fail_guard in [true, false] {
            let mut reads = 0;
            let checked = Cell::new(false);
            let result = observe(
                || {
                    reads += 1;
                    Ok(json!({"State":running()}))
                },
                BEFORE,
                33,
                || Ok(()),
                |_| {
                    if checked.replace(true) {
                        Err(missing())
                    } else {
                        Ok(())
                    }
                },
                || if fail_guard { Err(missing()) } else { Ok(()) },
            );
            assert!(matches!(result, Err(Error::Io(_))));
            assert_eq!(reads, if fail_guard { 1 } else { 2 });
        }
    }

    #[test]
    fn repeat_inspect_rejects_even_non_state_changes() {
        let mut records = ["one", "two"].into_iter();
        let result = observe(
            || Ok(json!({"State":running(),"Image":records.next().unwrap()})),
            BEFORE,
            33,
            || Ok(()),
            |_| Ok(()),
            || Ok(()),
        );
        assert!(matches!(result, Err(Error::Runtime)));
    }

    #[test]
    fn clean_exit_after_live_guard_observation_remains_unresolved() {
        let live = running();
        let finished = finished();
        assert_eq!(outcome(&finished, BEFORE, 33).unwrap(), Outcome::Exited);

        let mut records = [live, finished].into_iter();
        let result = observe(
            || Ok(json!({"State":records.next().unwrap()})),
            BEFORE,
            33,
            || Ok(()),
            |_| Ok(()),
            || Ok(()),
        );
        assert!(matches!(result, Err(Error::Runtime)));
        assert!(records.next().is_none());
    }

    #[test]
    fn a_clean_exit_between_live_observation_and_finish_keeps_the_attempt() {
        let observed = observe(
            || Ok(json!({"State":running()})),
            BEFORE,
            33,
            || Ok(()),
            |_| Ok(()),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(outcome(&finished(), BEFORE, 33).unwrap(), Outcome::Exited);
        assert!(matches!(
            observed.finish(
                || Ok(json!({"State":finished()})),
                |_| panic!("a changed record cannot reach placement"),
                || panic!("a changed record cannot reach the guard"),
                || panic!("a changed record cannot reach receipt checks"),
                |_, _| panic!("the unresolved attempt must stay in place"),
            ),
            Err(Error::Runtime)
        ));
    }

    #[test]
    fn final_checks_hold_the_original_process_handle_and_stop_on_temporary_errors() {
        struct Handle<'a>(&'a Cell<bool>);

        impl Drop for Handle<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }

        let expected = [
            "inspect",
            "placement",
            "guard",
            "receipt",
            "placement",
            "release",
        ];
        for fail_at in 0..=expected.len() {
            let alive = Cell::new(true);
            let observed = observe(
                || Ok(json!({"State":running()})),
                BEFORE,
                33,
                || Ok(Handle(&alive)),
                |_| Ok(()),
                || Ok(()),
            )
            .unwrap();
            let calls = RefCell::new(Vec::new());
            let step = |kind| {
                assert!(alive.get(), "the original handle must still be held");
                let mut calls = calls.borrow_mut();
                calls.push(kind);
                if calls.len() == fail_at {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock).into());
                }
                Ok(())
            };
            let result = observed.finish(
                || step("inspect").map(|()| json!({"State":running()})),
                |_| step("placement"),
                || step("guard"),
                || step("receipt"),
                |outcome, handle| {
                    assert_eq!(outcome, Outcome::Running);
                    assert!(handle.is_some());
                    step("release")
                },
            );
            if fail_at == 0 {
                assert_eq!(result.unwrap(), Outcome::Running);
                assert_eq!(*calls.borrow(), expected);
            } else {
                assert!(
                    matches!(result, Err(Error::Io(source)) if source.kind() == io::ErrorKind::WouldBlock)
                );
                assert_eq!(*calls.borrow(), expected[..fail_at]);
            }
            assert!(!alive.get());
        }
    }

    #[test]
    fn an_exited_workload_can_refuse_completion_at_publication() {
        let checked_receipt = Cell::new(false);
        let result = Observation::<()>::Exited.finish(
            || panic!("no live inspection for an exited init"),
            |_| panic!("no live placement for an exited init"),
            || panic!("no live child guard for an exited init"),
            || {
                checked_receipt.set(true);
                Ok(())
            },
            |outcome, handle| {
                assert_eq!(outcome, Outcome::Exited);
                assert!(handle.is_none() && checked_receipt.get());
                Err(GuardError::Mismatch.into())
            },
        );
        assert!(matches!(result, Err(Error::Guard(GuardError::Mismatch))));
    }

    #[test]
    fn success_requires_fresh_running_identity_or_observed_clean_exit() {
        let mut state = running();
        let before = BEFORE;
        assert_eq!(outcome(&state, before, 33).unwrap(), Outcome::Running);
        assert!(outcome(&state, before, 34).is_err());
        assert!(outcome(&state, started(&state).unwrap(), 33).is_err());
        let running = state.clone();
        state["Status"] = json!("exited");
        state["Running"] = json!(false);
        state["Pid"] = json!(0);
        state["ExitCode"] = json!(0);
        assert!(outcome(&state, before, 33).is_err());
        state["FinishedAt"] = json!("2026-01-02T00:00:01Z");
        assert_eq!(outcome(&state, before, 33).unwrap(), Outcome::Exited);
        for first in [state.clone(), running.clone()] {
            let expected_reads = if first == state { 1 } else { 2 };
            let mut records = [first, state.clone()].into_iter();
            let result = observe(
                || Ok(json!({"State":records.next().unwrap()})),
                before,
                33,
                || Err(Error::Io(rustix::io::Errno::SRCH.into())),
                |_: &()| panic!("no pinned init"),
                || panic!("no live init"),
            );
            let result = result.unwrap().finish(
                || panic!("clean exit needs no extra live read"),
                |_| panic!("clean exit needs no live placement"),
                || panic!("clean exit needs no child guard"),
                || Ok(()),
                |outcome, handle| {
                    assert_eq!(outcome, Outcome::Exited);
                    assert!(handle.is_none());
                    Ok(())
                },
            );
            assert_eq!(result.unwrap(), Outcome::Exited);
            assert_eq!(records.len(), 2 - expected_reads);
        }
        for (after, allowed) in [
            (state.clone(), true),
            (running.clone(), false),
            (
                {
                    let mut another = state.clone();
                    another["StartedAt"] = json!("2026-01-03T00:00:00Z");
                    another
                },
                false,
            ),
        ] {
            let mut records = [running.clone(), after].into_iter();
            let result = observe(
                || Ok(json!({"State":records.next().unwrap()})),
                before,
                33,
                || Ok(()),
                |_| Err(io::Error::from(io::ErrorKind::NotFound).into()),
                || panic!("no live init"),
            );
            assert_eq!(result.is_ok(), allowed);
        }
        assert!(
            observe(
                || Ok(json!({"State":running})),
                before,
                33,
                || Ok(()),
                |_| Err(Error::Placement),
                || panic!("wrong placement"),
            )
            .is_err()
        );
        for (field, value) in [
            ("ExitCode", json!(1)),
            ("StartedAt", json!(before)),
            ("Status", json!("created")),
            ("OOMKilled", json!(true)),
            ("Error", json!("failed")),
            ("Dead", json!(true)),
        ] {
            let mut failed = state.clone();
            failed[field] = value;
            assert!(outcome(&failed, before, 33).is_err());
        }
    }
}
