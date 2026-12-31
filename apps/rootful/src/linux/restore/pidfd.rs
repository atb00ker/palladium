use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::io::{self, Errno};
use rustix::process::{Pid, PidfdFlags, pidfd_open};

use crate::linux::Error;

pub(super) fn pin(pid: u32) -> Result<OwnedFd, Error> {
    let pid = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Error::Approval)?;
    Ok(pidfd_open(pid, PidfdFlags::empty()).map_err(std::io::Error::from)?)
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

fn wait_for_exit(mut read: impl FnMut() -> io::Result<[PollFlags; 2]>) -> Result<(), Error> {
    let exited = |events: PollFlags| {
        events.contains(PollFlags::IN) && (events - (PollFlags::IN | PollFlags::HUP)).is_empty()
    };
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

#[cfg(test)]
mod tests {
    use rustix::event::PollFlags;
    use rustix::io::Errno;

    use crate::linux::Error;
    use crate::linux::restore::pidfd::wait_for_exit;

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
}
