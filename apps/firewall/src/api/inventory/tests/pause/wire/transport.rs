//! Connected-pair fixture only. The live installed socket never uses this path.
use std::fs::{File, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use nix::sys::socket::{getsockopt, setsockopt, sockopt};
use palladium_firewall::contract::MAX_REQUEST;

use crate::api::inventory::TimedInput;
use crate::api::inventory::tests::pause::wire::FIXTURE;

const MAX_CHALLENGE: usize = 64 * 1024;

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

struct TimedWrite<'a>(&'a mut TimedInput);

impl Write for TimedWrite<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .stream
            .set_write_timeout(Some(remaining(self.0.deadline)?))?;
        self.0.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        remaining(self.0.deadline)?;
        self.0.stream.flush()
    }
}

struct Transport {
    input: BufReader<TimedInput>,
    _exclusive: File,
}

impl Transport {
    fn attach(
        socket: UnixStream,
        peer: (i32, u32),
        deadline: Instant,
        lock: File,
    ) -> io::Result<Self> {
        remaining(deadline)?;
        let credentials = getsockopt(&socket, sockopt::PeerCredentials)?;
        if peer != (credentials.pid(), credentials.uid()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected fixture socket peer",
            ));
        }
        lock.try_lock().map_err(io::Error::from)?;
        remaining(deadline)?;
        Ok(Self {
            input: BufReader::new(TimedInput {
                stream: socket,
                deadline,
            }),
            _exclusive: lock,
        })
    }

    fn receive(&mut self) -> io::Result<Vec<u8>> {
        let deadline = self.input.get_ref().deadline;
        remaining(deadline)?;
        let mut frame = Vec::new();
        (&mut self.input)
            .take(MAX_REQUEST + 1)
            .read_until(b'\n', &mut frame)?;
        if frame.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if frame.len() as u64 > MAX_REQUEST || !frame.ends_with(b"\n") {
            return Err(io::ErrorKind::InvalidData.into());
        }
        remaining(deadline)?;
        Ok(frame)
    }

    fn challenge(&mut self, frame: &[u8]) -> io::Result<()> {
        let Some(body) = frame.strip_suffix(b"\n") else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if body.is_empty() || frame.len() > MAX_CHALLENGE || body.contains(&b'\n') {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut output = TimedWrite(self.input.get_mut());
        output.write_all(frame)?;
        output.flush()
    }
}

fn self_peer() -> (i32, u32) {
    (
        i32::try_from(std::process::id()).unwrap(),
        nix::unistd::geteuid().as_raw(),
    )
}

fn lockfile() -> tempfile::NamedTempFile {
    tempfile::NamedTempFile::new().unwrap()
}

fn locked(path: &Path) -> bool {
    matches!(
        File::open(path).unwrap().try_lock(),
        Err(TryLockError::WouldBlock)
    )
}

#[test]
#[ignore = "needs Unix socket options in the disposable fixture"]
fn reverse_exchange_uses_one_peer_and_keeps_the_writer_alive() {
    let file = lockfile();
    let (socket, mut peer) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut wire = Transport::attach(
        socket,
        self_peer(),
        deadline,
        File::open(file.path()).unwrap(),
    )
    .unwrap();
    let (ready, evidence) = FIXTURE.split_once('\n').unwrap();
    peer.write_all(format!("{ready}\n").as_bytes()).unwrap();
    assert_eq!(wire.receive().unwrap(), format!("{ready}\n").as_bytes());
    assert!(locked(file.path()));

    let request = serde_json::from_str::<serde_json::Value>(evidence).unwrap()["echo"].clone();
    let request = format!("{request}\n");
    wire.challenge(request.as_bytes()).unwrap();
    let mut reverse = vec![0; request.len()];
    peer.read_exact(&mut reverse).unwrap();
    assert_eq!(reverse, request.as_bytes());
    peer.write_all(evidence.as_bytes()).unwrap();
    assert_eq!(wire.receive().unwrap(), evidence.as_bytes());
    assert!(locked(file.path()));
    drop(wire);
    assert!(!locked(file.path()));
}

#[test]
#[ignore = "needs Unix socket options in the disposable fixture"]
fn wrong_peer_or_busy_writer_refuses_the_connection() {
    let file = lockfile();
    let (pid, uid) = self_peer();
    let deadline = Instant::now() + Duration::from_secs(2);
    for peer in [(pid, uid ^ 1), (pid ^ 1, uid)] {
        let (socket, _remote) = UnixStream::pair().unwrap();
        let failure = Transport::attach(socket, peer, deadline, File::open(file.path()).unwrap());
        let error = failure.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "unexpected fixture socket peer");
        assert!(!locked(file.path()));
    }
    let (socket, _remote) = UnixStream::pair().unwrap();
    let writer = File::open(file.path()).unwrap();
    writer.try_lock().unwrap();
    let error = Transport::attach(
        socket,
        self_peer(),
        deadline,
        File::open(file.path()).unwrap(),
    )
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn expired_connection_leaves_the_fixture_lock_free() {
    let file = lockfile();
    let (socket, _peer) = UnixStream::pair().unwrap();
    let error = Transport::attach(
        socket,
        self_peer(),
        Instant::now(),
        File::open(file.path()).unwrap(),
    )
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(!locked(file.path()));
}

#[test]
#[ignore = "needs Unix socket options in the disposable fixture"]
fn deadline_covers_buffered_reads_and_reverse_writes() {
    let file = lockfile();
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let mut wire = Transport::attach(
        socket,
        self_peer(),
        Instant::now() + Duration::from_secs(2),
        File::open(file.path()).unwrap(),
    )
    .unwrap();
    peer.write_all(b"first\nsecond\n").unwrap();
    assert_eq!(wire.receive().unwrap(), b"first\n");
    assert_eq!(wire.input.buffer(), b"second\n");
    wire.input.get_mut().deadline = Instant::now();
    assert_eq!(wire.receive().unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        wire.challenge(b"request\n").unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
#[ignore = "needs Unix socket options in the disposable fixture"]
fn truncated_peer_and_invalid_challenge_fail_without_a_reply() {
    let file = lockfile();
    let (socket, mut peer) = UnixStream::pair().unwrap();
    let mut wire = Transport::attach(
        socket,
        self_peer(),
        Instant::now() + Duration::from_secs(2),
        File::open(file.path()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        wire.challenge(b"one\ntwo\n").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut large = vec![b'x'; MAX_CHALLENGE];
    large.push(b'\n');
    assert_eq!(
        wire.challenge(&large).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    peer.write_all(b"truncated").unwrap();
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(
        wire.receive().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        wire.receive().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    drop(wire);
    assert!(!locked(file.path()));
}

#[test]
#[ignore = "needs Unix socket options in the disposable fixture"]
fn a_stalled_peer_cannot_extend_the_exchange_deadline() {
    let file = lockfile();
    for write in [false, true] {
        let (socket, _peer) = UnixStream::pair().unwrap();
        setsockopt(&socket, sockopt::SndBuf, &4096).unwrap();
        let deadline = Instant::now() + Duration::from_millis(100);
        let mut wire = Transport::attach(
            socket,
            self_peer(),
            deadline,
            File::open(file.path()).unwrap(),
        )
        .unwrap();
        let error = if write {
            let mut frame = vec![b'x'; MAX_CHALLENGE - 1];
            frame.push(b'\n');
            wire.challenge(&frame).unwrap_err()
        } else {
            wire.receive().unwrap_err()
        };
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(locked(file.path()));
        drop(wire);
        assert!(!locked(file.path()));
    }
}
