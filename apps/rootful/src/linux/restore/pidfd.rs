use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::io::{self, Errno};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

use crate::linux::Error;

pub(super) fn pin(pid: u32) -> Result<OwnedFd, Error> {
    let pid = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Error::Approval)?;
    Ok(pidfd_open(pid, PidfdFlags::empty()).map_err(std::io::Error::from)?)
}

pub(super) fn is_absent(error: &Error) -> bool {
    matches!(error, Error::Io(source) if source.raw_os_error() == Some(Errno::SRCH.raw_os_error()))
}

pub(super) fn alive(handle: &OwnedFd) -> Result<(), Error> {
    if poll(
        &mut [PollFd::new(handle, PollFlags::IN)],
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(std::io::Error::from)?
        != 0
    {
        return Err(Error::Approval);
    }
    Ok(())
}

pub(super) fn wait_for_init_exit(init: &OwnedFd, monitor: &OwnedFd) -> Result<(), Error> {
    let mut handles = [
        PollFd::new(init, PollFlags::IN),
        PollFd::new(monitor, PollFlags::IN),
    ];
    wait_for_exit(|| {
        poll(&mut handles, None)?;
        Ok([handles[0].revents(), handles[1].revents()])
    })
}

fn exited(events: PollFlags) -> bool {
    events.contains(PollFlags::IN) && (events - (PollFlags::IN | PollFlags::HUP)).is_empty()
}

fn wait_for_exit(mut read: impl FnMut() -> io::Result<[PollFlags; 2]>) -> Result<(), Error> {
    loop {
        match read() {
            Err(Errno::INTR) => continue,
            Ok([init, monitor]) if exited(init) && (monitor.is_empty() || exited(monitor)) => {
                return Ok(());
            }
            _ => return Err(Error::Lifetime),
        }
    }
}

pub(super) fn kill_and_wait(init: &OwnedFd) -> Result<(), Error> {
    let budget = Duration::from_secs(5);
    let start = Instant::now();
    alive(init)?;
    pidfd_send_signal(init, Signal::KILL).map_err(std::io::Error::from)?;
    wait_after_signal(
        budget,
        || start.elapsed(),
        |timeout| {
            let mut handles = [PollFd::new(init, PollFlags::IN)];
            poll(&mut handles, Some(timeout))?;
            Ok(handles[0].revents())
        },
    )
}

fn wait_after_signal(
    budget: Duration,
    elapsed: impl Fn() -> Duration,
    mut read: impl FnMut(&Timespec) -> io::Result<PollFlags>,
) -> Result<(), Error> {
    loop {
        let remaining = budget.saturating_sub(elapsed());
        if remaining.is_zero() {
            return Err(Error::OwnerStop);
        }
        let timeout = Timespec::try_from(remaining).map_err(|_| Error::OwnerStop)?;
        match read(&timeout) {
            Err(Errno::INTR) => continue,
            Ok(events) if exited(events) => return Ok(()),
            _ => return Err(Error::OwnerStop),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use rustix::event::PollFlags;
    use rustix::io::Errno;

    use crate::linux::Error;
    use crate::linux::restore::pidfd::{wait_after_signal, wait_for_exit};

    #[test]
    fn observes_init_exit_with_surviving_monitor_after_interrupt() {
        let mut reads = [Err(Errno::INTR), Ok([PollFlags::IN, PollFlags::empty()])].into_iter();
        assert!(wait_for_exit(|| reads.next().expect("poll result")).is_ok());
    }

    #[test]
    fn observes_init_exit_when_both_handles_are_ready() {
        let exited = PollFlags::IN | PollFlags::HUP;
        assert!(wait_for_exit(|| Ok([exited, exited])).is_ok());
    }

    #[test]
    fn rejects_events_that_do_not_establish_init_exit() {
        for events in [
            [PollFlags::empty(), PollFlags::IN],
            [PollFlags::empty(), PollFlags::empty()],
            [PollFlags::HUP, PollFlags::empty()],
            [PollFlags::IN | PollFlags::ERR, PollFlags::empty()],
            [PollFlags::IN, PollFlags::NVAL],
        ] {
            assert!(matches!(wait_for_exit(|| Ok(events)), Err(Error::Lifetime)));
        }
        assert!(matches!(
            wait_for_exit(|| Err(Errno::IO)),
            Err(Error::Lifetime)
        ));
    }

    #[test]
    fn signal_wait_keeps_the_same_deadline_after_interrupt() {
        let seconds = Cell::new(0);
        let wait = wait_after_signal(
            Duration::from_secs(5),
            || Duration::from_secs(seconds.get()),
            |timeout| {
                assert_eq!(timeout.tv_sec, 5);
                seconds.set(5);
                Err(Errno::INTR)
            },
        );
        assert!(matches!(wait, Err(Error::OwnerStop)));
    }

    #[test]
    fn signal_wait_requires_exit_readiness() {
        let wait =
            |events| wait_after_signal(Duration::from_secs(5), || Duration::ZERO, |_| Ok(events));
        assert!(wait(PollFlags::IN | PollFlags::HUP).is_ok());
        assert!(matches!(wait(PollFlags::empty()), Err(Error::OwnerStop)));
        assert!(matches!(
            wait(PollFlags::IN | PollFlags::ERR),
            Err(Error::OwnerStop)
        ));
    }
}
