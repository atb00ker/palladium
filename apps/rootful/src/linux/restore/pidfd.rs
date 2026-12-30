use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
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
