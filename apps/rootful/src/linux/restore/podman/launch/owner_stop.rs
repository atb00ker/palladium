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

enum Outcome {
    CleanOwner,
    AlreadyExited,
    Stopped,
}

fn process_absent(error: &Error) -> bool {
    matches!(error, Error::Io(source)
        if source.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()))
}

fn verify_original_exit(
    observe_exit: impl Fn() -> Result<String, Error>,
    check_authority: impl FnOnce() -> Result<(), Error>,
    check_absence: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    let finished = observe_exit()?;
    check_authority()?;
    if observe_exit()? != finished {
        return Err(Error::OwnerStop);
    }
    check_absence()
}

fn stop_original(id: &str, boot: &str) -> Result<Outcome, Error> {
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
                return Ok(Outcome::CleanOwner);
            }
            let check_authority = || {
                let controller = records()?.controller;
                if controller != original || controller.stop_post(id, boot)? != StopCause::Killed {
                    return Err(Error::OwnerStop);
                }
                Ok(())
            };
            let pid = u32::try_from(completion.receipt.process[0])
                .ok()
                .filter(|pid| *pid > 1)
                .ok_or(Error::OwnerStop)?;
            let init = match pidfd::pin(pid) {
                Err(error) if process_absent(&error) => {
                    let socket = plan.engine.endpoint()?;
                    verify_original_exit(
                        || completion.stopped_finish(plan, &socket),
                        || {
                            plan.verify_stopped()?;
                            check_authority()
                        },
                        || {
                            socket.recheck()?;
                            if !matches!(pidfd::pin(pid), Err(error) if process_absent(&error)) {
                                return Err(Error::OwnerStop);
                            }
                            Ok(())
                        },
                    )?;
                    return Ok(Outcome::AlreadyExited);
                }
                result => result?,
            };
            let guard = plan.guard()?;
            stop_after_recheck(
                || {
                    completion.verify_stop_target(plan, &guard, pid)?;
                    pidfd::alive(&init)
                },
                check_authority,
                || pidfd::kill_and_wait(&init),
            )?;
            Ok(Outcome::Stopped)
        },
    )
}

pub(crate) fn stop_post(id: &str, boot: &str) -> Result<(), Error> {
    let message = match stop_original(id, boot).map_err(|_| Error::OwnerStop)? {
        Outcome::CleanOwner => return Ok(()),
        Outcome::AlreadyExited => {
            "The original Podman workload was already stopped. Starts remain inhibited."
        }
        Outcome::Stopped => "The original Podman init exit was observed after owner loss.",
    };
    writeln!(io::stdout().lock(), "{message}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn a_changed_finish_during_authority_recheck_is_unresolved() {
        let finished = Cell::new("original");
        let result = verify_original_exit(
            || Ok(finished.get().to_owned()),
            || {
                finished.set("changed");
                Ok(())
            },
            || panic!("changed exit must not be reported as verified"),
        );
        assert!(matches!(result, Err(Error::OwnerStop)));
        assert!(
            verify_original_exit(|| Ok(finished.get().to_owned()), || Ok(()), || Ok(()),).is_ok()
        );
    }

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
