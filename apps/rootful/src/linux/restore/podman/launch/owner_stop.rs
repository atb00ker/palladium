use std::io::{self, Write};

use crate::linux::Error;
use crate::linux::restore::podman::launch::status;
use crate::linux::restore::podman::origin::{Mode, StopCause};
use crate::linux::restore::record::boot_id;
use crate::linux::restore::{IntentStore, pidfd};
use crate::linux::store::Assignment;

fn stop_after_recheck(
    check_target: impl Fn() -> Result<(), Error>,
    check_authority: impl FnOnce() -> Result<(), Error>,
    stop: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    check_target()?;
    check_authority()?;
    check_target()?;
    stop()
}

fn stop_original(id: &str, boot: &str) -> Result<bool, Error> {
    if boot_id()? != boot {
        return Err(Error::OwnerStop);
    }
    let store = IntentStore::existing(IntentStore::directory()?, id)?;
    let staged = Assignment::open(id)?;
    let plan = &staged.plan;
    status::with_records(
        &store,
        &staged,
        Some(Mode::StopOnOwnerDeath),
        |completion, records| {
            let original = records()?.controller;
            if original.stop_post(id, boot)? == StopCause::Clean {
                return Ok(false);
            }
            let pid = u32::try_from(completion.receipt.process[0])
                .ok()
                .filter(|pid| *pid > 1)
                .ok_or(Error::OwnerStop)?;
            let init = pidfd::pin(pid)?;
            let guard = plan.guard()?;
            stop_after_recheck(
                || {
                    completion.verify_stop_target(plan, &guard, pid)?;
                    pidfd::alive(&init)
                },
                || {
                    let controller = records()?.controller;
                    if controller != original
                        || controller.stop_post(id, boot)? != StopCause::Killed
                    {
                        return Err(Error::OwnerStop);
                    }
                    Ok(())
                },
                || pidfd::kill_and_wait(&init),
            )?;
            Ok(true)
        },
    )
}

pub(crate) fn stop_post(id: &str, boot: &str) -> Result<(), Error> {
    if stop_original(id, boot).map_err(|_| Error::OwnerStop)? {
        writeln!(
            io::stdout().lock(),
            "The original Podman init exit was observed after owner loss."
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn never_signals_after_lost_target_or_control_evidence() {
        for fail_at in [0, 1, 2] {
            let check = Cell::new(0);
            let verify = || {
                let current = check.replace(check.get() + 1);
                if current == fail_at {
                    return Err(Error::OwnerStop);
                }
                Ok(())
            };
            assert!(stop_after_recheck(verify, verify, || panic!("unverified stop")).is_err());
        }
    }
}
