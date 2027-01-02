//! Disposable-guest check for the kernel namespace attached to a TAP queue.
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::process::{Command, Stdio};

use rustix::fd::OwnedFd;
use rustix::ioctl::opcode;
use rustix::process::{PidfdGetfdFlags, pidfd_getfd};

use crate::linux::Error;
use crate::linux::peer::{self, Identity};

pub(super) fn verify(
    pidfd: &OwnedFd,
    descriptor: i32,
    name: &str,
    expected: Identity,
) -> Result<(), Error> {
    let tap: File = pidfd_getfd(pidfd, descriptor, PidfdGetfdFlags::empty())?.into();
    let meta = tap.metadata()?;
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", tap.as_raw_fd()))?;
    if !meta.file_type().is_char_device()
        || meta.rdev() != fs::metadata("/dev/net/tun")?.rdev()
        || !info
            .lines()
            .filter_map(|line| line.strip_prefix("iff:"))
            .map(str::trim)
            .eq([name])
    {
        return Err(Error::Placement("supervised TAP descriptor"));
    }
    let python = fs::canonicalize("/usr/bin/python3")?;
    let interpreter = python.to_str().ok_or(Error::Approval)?;
    if !interpreter
        .strip_prefix("/usr/bin/python3.")
        .is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
        })
        || !peer::trusted(interpreter)?.is_file()
        || !peer::trusted("/usr/bin/timeout")?.is_file()
    {
        return Err(Error::Approval);
    }
    let script = "import fcntl, os, sys; fd = fcntl.ioctl(0, int(sys.argv[1])); m = os.fstat(fd); os.close(fd); print(m.st_dev, m.st_ino)";
    let output = Command::new("/usr/bin/timeout")
        .env_clear()
        .current_dir("/")
        .args([
            "--kill-after=1",
            "5",
            interpreter,
            "-I",
            "-S",
            "-c",
            script,
            &opcode::none(b'T', 227).to_string(),
        ])
        .stdin(Stdio::from(tap))
        .output()?;
    // The reaped diagnostic no longer holds a duplicate of the queue.
    if !output.status.success()
        || output.stdout != format!("{} {}\n", expected[0], expected[1]).as_bytes()
        || !output.stderr.is_empty()
    {
        return Err(Error::Placement("supervised TAP network namespace"));
    }
    Ok(())
}
