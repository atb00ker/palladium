//! The confined program. Tries one operation and exits with 0 when the kernel allowed it.

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::process::{Command, ExitCode};
use std::time::Duration;

use io_uring::IoUring;
use io_uring::squeue::Entry;
use nix::mount::{MsFlags, mount, umount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::ptrace;
use nix::sys::resource::{Resource, getrlimit};
use nix::sys::signal::kill;
use nix::sys::socket::{AddressFamily, SockFlag, SockProtocol, SockType, socket};
use nix::unistd::{Pid, Uid, chown};

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match attempt(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn attempt(arguments: &[&str]) -> Result<(), Box<dyn Error>> {
    match *arguments {
        ["read", path] => drop(fs::read(path)?),
        ["list", path] => drop(fs::read_dir(path)?),
        ["permissions", path] => fs::set_permissions(path, fs::metadata(path)?.permissions())?,
        ["write", path] => drop(OpenOptions::new().write(true).open(path)?),
        ["append", path] => drop(OpenOptions::new().append(true).open(path)?),
        ["lock", path] => File::open(path)?.lock()?,
        ["run", program, ref rest @ ..] => {
            if !Command::new(program).args(rest).status()?.success() {
                return Err("the program failed".into());
            }
        }
        ["label", expected] => {
            let label = fs::read_to_string("/proc/self/attr/current")?;
            if label.trim_end() != expected {
                return Err("another label".into());
            }
        }
        ["socket", family, transport] => {
            let (family, protocol) = match family {
                "inet" => (AddressFamily::Inet, None),
                "netlink" => (AddressFamily::Netlink, Some(SockProtocol::NetlinkRoute)),
                _ => (AddressFamily::Inet6, None),
            };
            let transport = if transport == "stream" {
                SockType::Stream
            } else {
                SockType::Datagram
            };
            drop(socket(family, transport, SockFlag::empty(), protocol)?);
        }
        ["connect", name] => {
            drop(UnixStream::connect_addr(&SocketAddr::from_abstract_name(
                name,
            )?)?);
        }
        ["listen", name] => {
            drop(UnixListener::bind_addr(&SocketAddr::from_abstract_name(
                name,
            )?)?);
        }
        ["signal", pid, signal] => kill(Pid::from_raw(pid.parse()?), Some(signal.parse()?))?,
        ["trace", pid] => {
            let pid = Pid::from_raw(pid.parse()?);
            ptrace::attach(pid)?;
            nix::sys::wait::waitpid(pid, None)?;
            ptrace::detach(pid, None)?;
        }
        ["own", path] => chown(path, Some(Uid::from_raw(1000)), None)?,
        ["mount", target] => {
            mount(
                Some("tmpfs"),
                target,
                Some("tmpfs"),
                MsFlags::empty(),
                None::<&str>,
            )?;
        }
        ["bind", source, target] => {
            mount(
                Some(source),
                target,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )?;
        }
        ["unmount", target] => umount(target)?,
        ["userns"] => unshare(CloneFlags::CLONE_NEWUSER)?,
        ["polling"] => drop(IoUring::<Entry>::builder().setup_sqpoll(10).build(4)?),
        ["files", expected] => {
            if getrlimit(Resource::RLIMIT_NOFILE)?.1 != expected.parse::<u64>()? {
                return Err("another limit".into());
            }
        }
        ["wait"] => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
        _ => return Err(io::Error::from(io::ErrorKind::InvalidInput).into()),
    }
    Ok(())
}
