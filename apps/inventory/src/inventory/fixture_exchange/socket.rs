//! Opt-in worker for a disposable installed Accept=yes socket.
use std::fs;
use std::io::{self, BufRead, BufReader, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::fs::{FileType, OFlags, fstat};
use rustix::net::sockopt::{
    Timeout, set_socket_passcred, set_socket_timeout, socket_peercred, socket_type,
};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags, SocketType,
    UCred, recvmsg, send,
};
use rustix::process::{geteuid, getuid};

use crate::inventory::config::{Config, open};
use crate::inventory::fixture_exchange::Producer;
use crate::inventory::fixture_pause::Pause;
use crate::inventory::{CONFIG, Inventory, Runtime};

const OPT_IN: &str = "/run/palladium-watch-pause/exchange";
const LIVE_OPT_IN: &str = "/run/palladium-watch-pause/exchange-live";
#[cfg(feature = "fixture-watcher-resume")]
const RESUME_OPT_IN: &str = "/run/palladium-watch-pause/exchange-resume";
const DEADLINE: Duration = Duration::from_secs(30);
const TERMINAL: &[u8] = b"done\n";

struct Channel<'fd> {
    fd: BorrowedFd<'fd>,
    peer: UCred,
    deadline: Instant,
}

impl<'fd> Channel<'fd> {
    fn accepted(
        fd: BorrowedFd<'fd>,
        stdout: BorrowedFd<'_>,
        deadline: Instant,
    ) -> io::Result<Self> {
        let input = fstat(fd)?;
        let output = fstat(stdout)?;
        if FileType::from_raw_mode(input.st_mode) != FileType::Socket
            || (input.st_dev, input.st_ino) != (output.st_dev, output.st_ino)
            || socket_type(fd)? != SocketType::STREAM
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let peer = socket_peercred(fd)?;
        if !peer.uid.is_root() || peer.pid.as_raw_nonzero().get() <= 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        set_socket_passcred(fd, true)?;
        Ok(Self { fd, peer, deadline })
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for &Channel<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        set_socket_timeout(self.fd, Timeout::Recv, Some(self.remaining()?))?;
        let mut buffer = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
        let mut control = RecvAncillaryBuffer::new(&mut buffer);
        let received = recvmsg(
            self.fd,
            &mut [IoSliceMut::new(bytes)],
            &mut control,
            RecvFlags::CMSG_CLOEXEC,
        )?;
        if received
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut messages = control.drain();
        let credential = messages.next();
        if received.bytes == 0 {
            // EOF on a PASSCRED stream can include credentials with no payload.
            if matches!(
                credential,
                None | Some(RecvAncillaryMessage::ScmCredentials(_))
            ) && messages.next().is_none()
            {
                return Ok(0);
            }
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if !matches!(credential, Some(RecvAncillaryMessage::ScmCredentials(found)) if found == self.peer)
            || messages.next().is_some()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.remaining()?;
        Ok(received.bytes)
    }
}

impl Write for &Channel<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        set_socket_timeout(self.fd, Timeout::Send, Some(self.remaining()?))?;
        Ok(send(self.fd, bytes, SendFlags::NOSIGNAL)?)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.remaining().map(|_| ())
    }
}

fn identifiers(path: &Path) -> io::Result<String> {
    let mut buffer = String::new();
    open(path, OFlags::RDONLY | OFlags::NONBLOCK)?
        .take(38)
        .read_to_string(&mut buffer)?;
    let identity = buffer
        .strip_suffix('\n')
        .ok_or(io::ErrorKind::InvalidData)?;
    if identity.len() != 36 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(identity.into())
}

fn opt_in(path: &Path) -> io::Result<()> {
    if !getuid().is_root() || !geteuid().is_root() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let devices: Vec<_> = fs::read_dir("/sys/class/net")?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<_>>()?;
    let marker = open(path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let info = marker.metadata()?;
    if devices != ["lo"]
        || !info.is_file()
        || info.uid() != 0
        || info.nlink() != 1
        || info.mode() & 0o7777 != 0o600
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut bytes = Vec::new();
    marker.take(7).read_to_end(&mut bytes)?;
    if bytes != b"probe\n" {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn terminal(input: impl BufRead) -> io::Result<()> {
    let mut line = Vec::new();
    input
        .take(TERMINAL.len() as u64)
        .read_until(b'\n', &mut line)?;
    if !line.is_empty() && line != TERMINAL {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(in crate::inventory) enum Exchange {
    Offline {
        hold: bool,
    },
    Live,
    #[cfg(feature = "fixture-watcher-resume")]
    Resume,
}

fn check_sources(config: &Config, owner: u32, mode: Exchange) -> io::Result<()> {
    // Keep the lab exchange away from unrelated runtime sockets.
    if config
        .instances
        .iter()
        .any(|instance| instance.runtime != Runtime::Podman || instance.owner_uid != owner)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if let Exchange::Live = mode {
        let [source] = config.instances.as_slice() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let [binding] = source.bindings.as_slice() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if binding.compose.is_some() {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    #[cfg(feature = "fixture-watcher-resume")]
    if let Exchange::Resume = mode {
        check_sources(config, owner, Exchange::Live)?;
        let expected = format!("/run/user/{owner}/podman/podman.sock");
        if config.instances[0].socket.as_os_str() != Path::new(&expected).as_os_str() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(())
}

#[cfg(feature = "fixture-watcher-resume")]
fn idle(fd: BorrowedFd<'_>, pidfd: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    // At a phase boundary, pending bytes, EOF and peer exit all fail closed.
    let mut peers = [
        PollFd::new(&fd, PollFlags::IN),
        PollFd::new(&pidfd, PollFlags::IN),
    ];
    if poll(&mut peers, Some(&Timespec::default()))? != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(in crate::inventory) async fn run(owner: u32, mode: Exchange) -> io::Result<()> {
    let deadline = Instant::now() + DEADLINE;
    let marker = match mode {
        Exchange::Offline { .. } => OPT_IN,
        Exchange::Live => LIVE_OPT_IN,
        #[cfg(feature = "fixture-watcher-resume")]
        Exchange::Resume => RESUME_OPT_IN,
    };
    opt_in(Path::new(marker))?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let channel = Channel::accepted(stdin.as_fd(), stdout.as_fd(), deadline)?;
    let pause = Pause::installed(owner)?;
    let config_path = Path::new(CONFIG);
    let config = Config::read(config_path)?;
    check_sources(&config, owner, mode)?;
    let producer = Producer {
        boot: identifiers(Path::new("/proc/sys/kernel/random/boot_id"))?,
        watcher: identifiers(Path::new("/proc/sys/kernel/random/uuid"))?,
        owner,
        config,
        config_path: Some(config_path),
        inventory: Inventory {
            pause: Some(pause),
            ..Inventory::default()
        },
    };
    tokio::time::timeout_at(deadline.into(), async {
        let mut input = BufReader::new(&channel);
        let _inventory = match mode {
            Exchange::Offline { .. } => producer.exchange(&mut input, &channel).await?,
            Exchange::Live => {
                producer
                    .live_exchange(&mut input, &channel, deadline)
                    .await?
            }
            #[cfg(feature = "fixture-watcher-resume")]
            Exchange::Resume => {
                use rustix::process::{PidfdFlags, pidfd_open};

                let pidfd = pidfd_open(channel.peer.pid, PidfdFlags::empty())?;
                let boot = producer.boot.clone();
                let check = || {
                    idle(channel.fd, pidfd.as_fd())?;
                    opt_in(Path::new(marker))?;
                    if identifiers(Path::new("/proc/sys/kernel/random/boot_id"))? != boot {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    channel.remaining().map(|_| ())
                };
                let reader = producer
                    .resume_exchange(&mut input, &channel, deadline, check)
                    .await?;
                channel.remaining()?;
                terminal(&mut input)?;
                channel.remaining()?;
                drop(reader);
                return Ok(());
            }
        };
        if !matches!(mode, Exchange::Offline { hold: false }) {
            channel.remaining()?;
            terminal(&mut input)?;
            channel.remaining()?;
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::net::UnixStream;

    #[cfg(feature = "fixture-watcher-resume")]
    #[test]
    fn resume_requires_the_dedicated_option_and_a_live_idle_peer() -> io::Result<()> {
        use rustix::process::{PidfdFlags, getpid, pidfd_open};

        let flag = "--stream-pause-resume-exchange-fixture";
        assert!(matches!(
            crate::mode(&[flag.into(), "1201".into()]),
            Ok(crate::inventory::Mode::PauseResumeExchange(1201))
        ));
        for uid in ["0", "owner", "4294967295"] {
            assert!(crate::mode(&[flag.into(), uid.into()]).is_err());
        }
        assert!(crate::mode(&[flag.into(), "1201".into(), "--hold-for-verifier".into()]).is_err());
        let mut config = crate::inventory::tests::mock_config(
            Path::new("/run/user/1201/podman/podman.sock"),
            Runtime::Podman,
        );
        config.instances[0].owner_uid = 1201;
        check_sources(&config, 1201, Exchange::Resume)?;
        config.instances[0].socket = "/run/user/1201//podman/podman.sock".into();
        assert!(check_sources(&config, 1201, Exchange::Resume).is_err());
        let pidfd = pidfd_open(getpid(), PidfdFlags::empty())?;
        let (mut client, mut worker) = UnixStream::pair()?;
        idle(worker.as_fd(), pidfd.as_fd())?;
        client.write_all(b"x")?;
        assert!(idle(worker.as_fd(), pidfd.as_fd()).is_err());
        worker.read_exact(&mut [0])?;
        drop(client);
        assert!(idle(worker.as_fd(), pidfd.as_fd()).is_err());
        Ok(())
    }

    #[test]
    fn refuses_distinct_input_and_output_endpoints_before_peer_check() {
        let (input, other) = UnixStream::pair().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = Channel::accepted(input.as_fd(), other.as_fd(), deadline);
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn held_exchange_accepts_only_close_or_the_terminal_line() {
        assert!(terminal(&b""[..]).is_ok());
        let mut input = &b"done\nignored"[..];
        assert!(terminal(&mut input).is_ok());
        assert_eq!(input, b"ignored");
        for bytes in [b"done".as_slice(), b"go\n", b"done!\n", b"dome\n"] {
            assert_eq!(
                terminal(bytes).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn hold_requires_the_explicit_fixture_option() {
        let mut args = vec!["--stream-pause-exchange-fixture".into(), "1201".into()];
        assert!(matches!(
            crate::mode(&args),
            Ok(crate::inventory::Mode::PauseExchange {
                uid: 1201,
                hold: false
            })
        ));
        args.push("--hold-for-verifier".into());
        assert!(matches!(
            crate::mode(&args),
            Ok(crate::inventory::Mode::PauseExchange {
                uid: 1201,
                hold: true
            })
        ));
        args.push("--hold-for-verifier".into());
        assert!(crate::mode(&args).is_err());
    }

    #[test]
    fn live_exchange_requires_its_own_mode_and_one_ordinary_podman_binding() {
        for (uid, accepted) in [("1201", true), ("0", false), ("owner", false)] {
            let args = ["--stream-pause-live-exchange-fixture".into(), uid.into()];
            assert_eq!(
                matches!(
                    crate::mode(&args),
                    Ok(crate::inventory::Mode::PauseLiveExchange(1201))
                ),
                accepted
            );
        }
        let config = serde_json::json!({"version":1,"instances":[{
            "id":"one","runtime":"podman","owner_uid":1201,"socket":"/run/user/1201/one.sock",
            "bindings":[{"deployment":"worker","container_id":"a".repeat(64)}]
        }]});
        let parse =
            |value: &serde_json::Value| Config::parse(&serde_json::to_vec(value).unwrap()).unwrap();
        let one = parse(&config);
        assert!(check_sources(&one, 1201, Exchange::Live).is_ok());
        assert!(check_sources(&one, 1202, Exchange::Live).is_err());
        let mut two = config.clone();
        let mut second = config["instances"][0].clone();
        second["id"] = "two".into();
        second["socket"] = "/run/user/1201/two.sock".into();
        two["instances"].as_array_mut().unwrap().push(second);
        assert!(check_sources(&parse(&two), 1201, Exchange::Live).is_err());
        assert!(check_sources(&parse(&two), 1201, Exchange::Offline { hold: true }).is_ok());
        let mut compose = config;
        compose["instances"][0]["bindings"][0]["compose"] = serde_json::json!({
            "project":"demo","service":"service","replica":1
        });
        assert!(check_sources(&parse(&compose), 1201, Exchange::Live).is_err());
    }
}
