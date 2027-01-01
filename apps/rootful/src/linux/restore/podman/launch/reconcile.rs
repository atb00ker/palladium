//! Reconcile the original Podman workload after verified process exit.
//! Keep its attempt and completion intact.
use std::io::{self, Write};
use std::process::Stdio;

use crate::linux::restore::completion::token;
use crate::linux::restore::podman::launch::inspect_stopped;
use crate::linux::restore::podman::launch::proof::encode;
use crate::linux::restore::podman::launch::status::{self, Completion};
use crate::linux::restore::podman::origin::{Mode, PODMAN, trusted};
use crate::linux::restore::record::boot_id;
use crate::linux::restore::{IntentStore, pidfd};
use crate::linux::store::Assignment;
use crate::linux::{Error, runtime};

pub(super) fn require_absent(completion: &Completion, owner: u32) -> Result<(), Error> {
    let init = u32::try_from(completion.receipt.process[0]).map_err(|_| Error::OwnerStop)?;
    for pid in [init, completion.receipt.monitor.pid, owner] {
        if pid <= 1 || !matches!(pidfd::pin(pid), Err(error) if pidfd::is_absent(&error)) {
            return Err(Error::OwnerStop);
        }
    }
    Ok(())
}

pub(crate) fn reconcile(id: &str, boot: &str) -> Result<(), Error> {
    if boot_id()? != boot {
        return Err(Error::Approval);
    }
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let mode = Some(Mode::StopOnOwnerDeath);
    let staged = Assignment::open(id)?;
    let plan = &staged.plan;
    if plan.image_repository.is_none() {
        return Err(Error::ImageProvenance);
    }
    let endpoint = plan.engine.endpoint()?;
    let guard = plan.guard()?;
    let admission = guard.admit()?;
    let (observed, needs_stop) =
        status::with_records(&store, &staged, mode, |completion, records| {
            let owner = records()?.controller.owner.pid;
            completion.verify_program(admission.program_identity())?;
            require_absent(completion, owner)?;
            let needs_stop = completion.stopped_finish(plan, &endpoint).is_err();
            if needs_stop {
                completion.verify_stale_running(plan, &endpoint)?;
            }
            guard.recheck_admission(&admission)?;
            require_absent(completion, owner)?;
            records()?;
            Ok((encode(completion)?, needs_stop))
        })?;
    // Podman's own cleanup callback may need the staged assignment. The
    // stable restore lock still serializes operations on this subject.
    drop(staged);
    if needs_stop {
        trusted(PODMAN)?;
        let stop = runtime::command("/usr/bin/timeout")
            .args([
                "--kill-after=1",
                "15",
                PODMAN,
                "--remote=false",
                "stop",
                "--time",
                "1",
                id,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        // Podman can commit the exited state and return 125 when conmon
        // left no exit status. Require independent readback in either case.
        if !matches!(stop.code(), Some(0 | 125)) {
            return Err(Error::Runtime);
        }
    }
    let staged = Assignment::open(id)?;
    let predecessor = status::with_records(&store, &staged, mode, |completion, records| {
        let owner = records()?.controller.owner.pid;
        if encode(completion)? != observed {
            return Err(Error::Restore);
        }
        let finished = completion.stopped_finish(&staged.plan, &endpoint)?;
        staged.plan.verify_stopped()?;
        guard.recheck_admission(&admission)?;
        require_absent(completion, owner)?;
        if completion.stopped_finish(&staged.plan, &endpoint)? != finished {
            return Err(Error::Restore);
        }
        let predecessor = if completion.has_restart_comparison()
            && inspect_stopped(&staged.plan, &endpoint, Some(completion), |_, _| Ok(())).is_ok()
        {
            Some(token(&observed))
        } else {
            None
        };
        guard.recheck_admission(&admission)?;
        require_absent(completion, owner)?;
        records()?;
        Ok(predecessor)
    })?;
    let mut output = io::stdout().lock();
    writeln!(
        output,
        "podman_stopped The original workload is stopped. Starts remain inhibited."
    )?;
    if let Some(predecessor) = predecessor {
        writeln!(output, "podman_predecessor {predecessor}")?;
    }
    Ok(())
}
