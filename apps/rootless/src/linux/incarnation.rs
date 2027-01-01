use std::fs::{self, File, TryLockError};
use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

use rustix::fd::OwnedFd;
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, ResolveFlags, openat2, renameat_with};
use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, UCred, connect, socket_with,
};
use serde::{Deserialize, Serialize};

use crate::linux::peer::{Identity, identity, open};
use crate::linux::store::{Assignment, read};
use crate::linux::{Error, ROOT, protocol};

pub(crate) type Generation = [u8; 16];
const MAX_RECORD: u64 = 512;

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    generation: Generation,
    pid: u32,
    socket: Identity,
}

impl Record {
    fn read(file: &File) -> Result<Self, Error> {
        let record: Self =
            serde_json::from_slice(&read(file, MAX_RECORD)?).map_err(|_| Error::Approval)?;
        if record.generation == [0; 16] || record.pid <= 1 || record.socket[1] == 0 {
            return Err(Error::Approval);
        }
        Ok(record)
    }
}

fn lock_path(uid: u32) -> String {
    format!("{ROOT}/{uid}.lock")
}

pub(super) fn reserve_owner(uid: u32) -> Result<File, Error> {
    lock_owner(uid, true)
}

#[cfg(all(feature = "research-podman-create", debug_assertions))]
pub(super) fn hold_owner(uid: u32) -> Result<File, Error> {
    lock_owner(uid, false)
}

fn lock_owner(uid: u32, create: bool) -> Result<File, Error> {
    let lock = lock_file(&lock_path(uid), create)?;
    lock.try_lock().map_err(|_| Error::Approval)?;
    check_reserved(uid, &lock)?;
    Ok(lock)
}

pub(super) fn check_reserved(uid: u32, lock: &File) -> Result<(), Error> {
    require_identity(
        &lock_file(&lock_path(uid), false)?,
        identity(&lock.metadata()?),
    )?;
    if lock.metadata()?.len() != 0
        || !matches!(fs::symlink_metadata(protocol::path(uid)), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(Error::Approval);
    }
    let prefix = format!("{uid}-");
    let pending = format!("{uid}.");
    for entry in fs::read_dir(Assignment::directory()?)? {
        let name = entry?.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.starts_with(prefix.as_bytes()) || bytes.starts_with(pending.as_bytes()) {
            return Err(Error::Approval);
        }
    }
    Ok(())
}

fn lock_file(path: &str, create: bool) -> Result<File, Error> {
    let file = if create {
        File::from(openat2(
            CWD,
            path,
            OFlags::CREATE | OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )?)
    } else {
        open(path, OFlags::RDONLY | OFlags::NONBLOCK)?
    };
    let metadata = file.metadata()?;
    if metadata.uid() != 0
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
        || !metadata.is_file()
    {
        return Err(Error::Approval);
    }
    Ok(file)
}

fn socket_file(path: &str) -> Result<File, Error> {
    let file = open(path, OFlags::PATH)?;
    let metadata = file.metadata()?;
    if metadata.uid() != 0
        || metadata.mode() & 0o7777 != 0o666
        || metadata.nlink() != 1
        || !metadata.file_type().is_socket()
    {
        return Err(Error::Approval);
    }
    Ok(file)
}

fn probe(socket: &File) -> Result<Option<UCred>, Error> {
    let probe = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    let path = format!("/proc/self/fd/{}", socket.as_raw_fd());
    match connect(&probe, &SocketAddrUnix::new(path.as_str())?) {
        Ok(()) => Ok(Some(socket_peercred(&probe)?)),
        Err(Errno::CONNREFUSED) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn require_identity(file: &File, expected: Identity) -> Result<(), Error> {
    if identity(&file.metadata()?) != expected {
        return Err(Error::Approval);
    }
    Ok(())
}

fn reclaim(
    path: &str,
    record: &Record,
    socket: &File,
    recheck: impl FnOnce() -> Result<File, Error>,
) -> Result<(), Error> {
    require_identity(socket, record.socket)?;
    if probe(socket)?.is_some() {
        return Err(Error::Approval);
    }
    require_identity(&recheck()?, record.socket)?;
    fs::remove_file(path)?;
    Ok(())
}

pub(crate) struct Broker {
    // Drop the listener before releasing the lifetime lock.
    pub(crate) listener: OwnedFd,
    lock: File,
    lock_path: String,
    path: String,
    record: Record,
}

impl Broker {
    pub(crate) fn bind(uid: u32) -> Result<Self, Error> {
        let lock_path = lock_path(uid);
        let lock = lock_file(&lock_path, true)?;
        Self::publish(uid, lock_path, lock, true)
    }

    #[cfg(test)]
    pub(crate) fn fresh(uid: u32) -> Result<Self, Error> {
        use std::os::unix::fs::OpenOptionsExt;
        if !matches!(fs::symlink_metadata(protocol::path(uid)), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(Error::Approval);
        }
        let path = lock_path(uid);
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Self::publish(uid, path, lock, false)
    }

    fn publish(
        uid: u32,
        lock_path: String,
        mut lock: File,
        allow_reclaim: bool,
    ) -> Result<Self, Error> {
        lock.try_lock().map_err(|_| Error::Approval)?;
        crate::linux::managed::require_manual_owner(uid)?;
        // A different broker could have won the lock after create_new.
        if !allow_reclaim && lock.metadata()?.len() != 0 {
            return Err(Error::Approval);
        }
        let locked = identity(&lock.metadata()?);
        let recheck_lock = || require_identity(&lock_file(&lock_path, false)?, locked);
        recheck_lock()?;

        let path = protocol::path(uid);
        match socket_file(&path) {
            Ok(_) if !allow_reclaim => return Err(Error::Approval),
            Ok(socket) => reclaim(&path, &Record::read(&lock)?, &socket, || {
                recheck_lock()?;
                socket_file(&path)
            })?,
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let mut generation = [0; 16];
        open("/dev/urandom", OFlags::RDONLY)?.read_exact(&mut generation)?;
        if generation == [0; 16] {
            return Err(Error::Approval);
        }
        let private = Assignment::directory()?;
        let nonce: String = generation
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let pending = format!("{private}/{uid}.{nonce}.sock");
        // Publish the pathname only after the listener and its record are ready.
        let listener = protocol::listener(&pending)?;
        fs::set_permissions(&pending, fs::Permissions::from_mode(0o666))?;
        let record = Record {
            generation,
            pid: std::process::id(),
            socket: identity(&socket_file(&pending)?.metadata()?),
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| Error::Approval)?;
        lock.set_len(0)?;
        lock.rewind()?;
        lock.write_all(&bytes)?;
        lock.sync_all()?;
        recheck_lock()?;
        require_identity(&socket_file(&pending)?, record.socket)?;
        renameat_with(CWD, &pending, CWD, &path, RenameFlags::NOREPLACE)?;
        let broker = Self {
            lock,
            lock_path,
            path,
            record,
            listener,
        };
        broker.check()?;
        Ok(broker)
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        let current = lock_file(&self.lock_path, false)?;
        require_identity(&current, identity(&self.lock.metadata()?))?;
        require_identity(&socket_file(&self.path)?, self.record.socket)?;
        if Record::read(&current)? != self.record {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(crate) fn generation(&self) -> Generation {
        self.record.generation
    }
}

pub(crate) fn active(uid: u32) -> Result<Generation, Error> {
    let lock_path = lock_path(uid);
    let lock = lock_file(&lock_path, false)?;
    let locked = identity(&lock.metadata()?);
    let record = Record::read(&lock)?;
    let path = protocol::path(uid);
    let socket = socket_file(&path)?;
    require_identity(&socket, record.socket)?;
    let peer = probe(&socket)?.ok_or(Error::Approval)?;
    if !peer.uid.is_root() || peer.pid.as_raw_nonzero().get() as u32 != record.pid {
        return Err(Error::Approval);
    }
    let current = lock_file(&lock_path, false)?;
    require_identity(&current, locked)?;
    require_identity(&socket_file(&path)?, record.socket)?;
    if Record::read(&current)? != record
        || !matches!(current.try_lock(), Err(TryLockError::WouldBlock))
    {
        return Err(Error::Approval);
    }
    Ok(record.generation)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "pd-broker-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).into_os_string().into_string().unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn record(socket: &File) -> Record {
        Record {
            generation: [7; 16],
            pid: std::process::id(),
            socket: identity(&socket.metadata().unwrap()),
        }
    }

    #[test]
    fn published_listener_is_live_until_closed_and_only_then_can_be_reclaimed() {
        let temp = Fixture::new();
        let pending = temp.path("pending");
        let path = temp.path("owner.sock");
        let listener = protocol::listener(&pending).unwrap();
        let socket = open(&pending, OFlags::PATH).unwrap();
        let record = record(&socket);
        fs::write(&path, b"existing").unwrap();
        assert_eq!(
            renameat_with(CWD, &pending, CWD, &path, RenameFlags::NOREPLACE),
            Err(Errno::EXIST)
        );
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        fs::remove_file(&path).unwrap();
        renameat_with(CWD, &pending, CWD, &path, RenameFlags::NOREPLACE).unwrap();
        let current = || open(&path, OFlags::PATH);
        require_identity(&current().unwrap(), record.socket).unwrap();
        let peer = probe(&socket).unwrap().unwrap();
        assert_eq!(peer.pid.as_raw_nonzero().get() as u32, record.pid);
        assert!(reclaim(&path, &record, &socket, current).is_err());
        assert!(fs::exists(&path).unwrap());
        drop(listener);
        assert!(probe(&socket).unwrap().is_none());
        reclaim(&path, &record, &socket, current).unwrap();
        assert!(!fs::exists(path).unwrap());
    }

    #[test]
    fn refuses_ambiguous_probe_and_replaced_path() {
        let temp = Fixture::new();
        let path = temp.path("owner.sock");
        let stream = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let address = SocketAddrUnix::new(path.as_str()).unwrap();
        rustix::net::bind(&stream, &address).unwrap();
        rustix::net::listen(&stream, 1).unwrap();
        let socket = open(&path, OFlags::PATH).unwrap();
        let expected = record(&socket);
        assert!(probe(&socket).is_err());
        assert!(reclaim(&path, &expected, &socket, || open(&path, OFlags::PATH)).is_err());
        assert!(fs::exists(&path).unwrap());

        let stale_path = temp.path("stale.sock");
        let listener = protocol::listener(&stale_path).unwrap();
        let stale = open(&stale_path, OFlags::PATH).unwrap();
        let stale_record = record(&stale);
        drop(listener);
        assert!(
            reclaim(&stale_path, &expected, &stale, || open(
                &stale_path,
                OFlags::PATH
            ))
            .is_err()
        );
        fs::rename(&path, &stale_path).unwrap();
        assert!(
            reclaim(&stale_path, &stale_record, &stale, || open(
                &stale_path,
                OFlags::PATH
            ))
            .is_err()
        );
        assert!(fs::exists(&stale_path).unwrap());
    }

    #[test]
    fn full_live_listener_queue_is_not_proof_of_staleness() {
        let temp = Fixture::new();
        let path = temp.path("owner.sock");
        let _listener = protocol::listener(&path).unwrap();
        let socket = open(&path, OFlags::PATH).unwrap();
        let expected = record(&socket);
        let mut queued = Vec::new();
        for _ in 0..32 {
            let client = socket_with(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            let address = SocketAddrUnix::new(path.as_str()).unwrap();
            match connect(&client, &address) {
                Ok(()) => queued.push(client),
                Err(Errno::AGAIN) => break,
                Err(error) => panic!("unexpected probe result: {error}"),
            }
        }
        assert!(queued.len() < 32);
        assert!(probe(&socket).is_err());
        assert!(reclaim(&path, &expected, &socket, || open(&path, OFlags::PATH)).is_err());
        assert!(fs::exists(&path).unwrap());
    }

    #[test]
    fn lifetime_locks_are_independent_and_replacement_changes_identity() {
        let temp = Fixture::new();
        let first = temp.path("owner-a.lock");
        let second = temp.path("owner-b.lock");
        fs::write(&first, []).unwrap();
        fs::write(&second, []).unwrap();
        let locked = File::open(&first).unwrap();
        locked.try_lock().unwrap();
        let another = File::open(&first).unwrap();
        assert!(matches!(another.try_lock(), Err(TryLockError::WouldBlock)));
        File::open(&second).unwrap().try_lock().unwrap();
        let expected = identity(&locked.metadata().unwrap());
        fs::rename(&second, &first).unwrap();
        assert!(require_identity(&File::open(&first).unwrap(), expected).is_err());
    }

    #[test]
    fn malformed_or_missing_incarnation_record_is_rejected() {
        let temp = Fixture::new();
        let path = temp.path("owner.lock");
        for bytes in [
            b"".as_slice(),
            br#"{"pid":36,"socket":[1,2]}"#,
            br#"{"generation":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"pid":36,"socket":[1,2]}"#,
        ] {
            fs::write(&path, bytes).unwrap();
            assert!(Record::read(&File::open(&path).unwrap()).is_err());
        }
    }
}
