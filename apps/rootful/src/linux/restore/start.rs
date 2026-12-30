use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;

use palladium_firewall_guard::Guard;
use rustix::fs::OFlags;
use serde_json::Value;

use crate::linux::restore::IntentStore;
use crate::linux::restore::lease::Attempt;
use crate::linux::restore::record::Record;
use crate::linux::store::{self, Assignment};
use crate::linux::{Error, Plan};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Running,
    Exited,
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

fn observe(
    mut read: impl FnMut() -> Result<Value, Error>,
    before: &str,
    pid: u64,
    placement: impl FnOnce() -> Result<(), Error>,
) -> Result<Outcome, Error> {
    let record = read()?;
    let state = &record["State"];
    let result = outcome(state, before, pid)?;
    if result == Outcome::Running
        && let Err(error) = placement()
    {
        if !matches!(&error, Error::Io(source) if source.kind() == io::ErrorKind::NotFound) {
            return Err(error);
        }
        // A short-lived init may have exited between inspect and opening /proc.
        // Observe the same launch again. Never issue another start.
        let final_record = read()?;
        let state_after = &final_record["State"];
        if started(state_after)? != started(state)?
            || outcome(state_after, before, pid)? != Outcome::Exited
        {
            return Err(Error::Placement);
        }
        return Ok(Outcome::Exited);
    }
    Ok(result)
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
    pub(crate) fn supervised_start(self, guard: &Guard) -> Result<(), Error> {
        let socket = self.restore_endpoint()?;
        let id = self.plan.container_id.clone();
        let store = IntentStore::new(&id)?;
        let enrollment = store.completed(&store.assignment)?;
        let bytes = self.bytes()?;
        store.recheck(
            &store.assignment,
            &enrollment,
            store::MAX_ASSIGNMENT,
            &bytes,
        )?;
        let prior = self.plan.inspect_at(&socket)?;
        let before = started(&prior["State"])?;
        let seal = store.check_seal(&self.plan, self.digest(), &socket)?;
        let admission = guard.admit()?;
        self.recheck()?;
        self.require_idle()?;
        let record = Record::new(&self.plan, self.digest(), &seal)?;
        let attempt = Attempt::begin(&store.directory, &id, self.identity()?, &record)?;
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
            self.arm(socket.identity(), Some(attempt.lease))?;
            drop(admission);
            drop(self);
            socket.start(&id)?;
            let current = Self::open(&id)?;
            let receipt = current.consume("started")?;
            if receipt.lease != Some(attempt.lease)
                || receipt.config.is_none()
                || current.bytes()? != bytes
            {
                return Err(Error::Approval);
            }
            current.require_idle()?;
            let process = receipt.process.ok_or(Error::Placement)?;
            let plan = current.release();
            let result = observe(
                || plan.record(&socket),
                before,
                process[0],
                || plan.running_identity(process),
            )?;
            guard.verify()?;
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
            receipt.check(&current)?;
            attempt.finish(&store.directory, &id)?;
            Ok(result)
        })();
        let outcome = result.map_err(|_: Error| Error::Pending)?;
        let _ = writeln!(
            io::stdout().lock(),
            "{}",
            match outcome {
                Outcome::Running => "running",
                Outcome::Exited => "exited",
            }
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn success_requires_fresh_running_identity_or_observed_clean_exit() {
        let mut state = json!({"Status":"running","Running":true,"Pid":33,"StartedAt":"2026-01-02T00:00:00Z",
            "Restarting":false,"Paused":false,"Dead":false,"OOMKilled":false,"Error":""});
        let before = "2026-01-01T00:00:00Z";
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
                || Err(io::Error::from(io::ErrorKind::NotFound).into()),
            );
            assert_eq!(result.is_ok(), allowed);
        }
        assert!(
            observe(
                || Ok(json!({"State":running})),
                before,
                33,
                || Err(Error::Placement)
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
