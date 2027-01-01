use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;

use rustix::fs::{Mode, OFlags, RenameFlags, ResolveFlags, openat2, renameat_with};

#[cfg(all(feature = "research-podman-create", debug_assertions))]
use crate::linux::managed::restore::valid_boot;
use crate::linux::managed::{STATE, require};
use crate::linux::peer::{identity, open};
use crate::linux::store::read;
use crate::linux::{Error, ROOT};

fn entry(directory: &File, name: &str, flags: OFlags) -> Result<File, Error> {
    let mode = if flags.contains(OFlags::CREATE) {
        Mode::from_raw_mode(0o600)
    } else {
        Mode::empty()
    };
    Ok(openat2(
        directory,
        name,
        flags | OFlags::CLOEXEC,
        mode,
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH,
    )?
    .into())
}

fn directory() -> Result<File, Error> {
    let file = open(STATE, OFlags::DIRECTORY | OFlags::RDONLY)?;
    let meta = file.metadata()?;
    require(meta.uid() == 0 && meta.mode() & 0o7777 == 0o700)?;
    Ok(file)
}

fn absent(dir: &File, name: &str) -> Result<(), Error> {
    match entry(dir, name, OFlags::PATH) {
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::Approval),
    }
}

fn protected(dir: &File, name: &str) -> Result<File, Error> {
    let current = entry(dir, name, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let meta = current.metadata()?;
    require(
        meta.is_file()
            && meta.uid() == dir.metadata()?.uid()
            && meta.mode() & 0o7777 == 0o600
            && meta.nlink() == 1,
    )?;
    Ok(current)
}

fn matches(dir: &File, name: &str, held: &File, bytes: &[u8]) -> Result<(), Error> {
    let current = protected(dir, name)?;
    require(
        identity(&current.metadata()?) == identity(&held.metadata()?)
            && read(&current, bytes.len() as u64)? == bytes,
    )
}

// Even a failed write reserves this name. Never unlink or overwrite it.
fn exclusive(dir: &File, name: &str, bytes: &[u8]) -> Result<File, Error> {
    let mut file = entry(dir, name, OFlags::CREATE | OFlags::WRONLY | OFlags::EXCL)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    dir.sync_all()?;
    matches(dir, name, &file, bytes)?;
    Ok(file)
}

pub(super) struct Attempt {
    dir: File,
    name: String,
}

impl Attempt {
    pub(super) fn name(uid: u32) -> String {
        format!("{uid}.restore-attempt")
    }

    fn runtime() -> Result<File, Error> {
        let dir = open(ROOT, OFlags::DIRECTORY | OFlags::RDONLY)?;
        let meta = dir.metadata()?;
        require(meta.uid() == 0 && meta.mode() & 0o022 == 0)?;
        Ok(dir)
    }

    pub(super) fn fresh(uid: u32) -> Result<Self, Error> {
        let dir = Self::runtime()?;
        let name = Self::name(uid);
        absent(&dir, &name)?;
        Ok(Self { dir, name })
    }

    pub(super) fn persist(&self, bytes: &[u8]) -> Result<File, Error> {
        exclusive(&self.dir, &self.name, bytes)
    }

    pub(super) fn verify(&self, held: &File, bytes: &[u8]) -> Result<(), Error> {
        self.verify_at(&Self::runtime()?, held, bytes)
    }

    fn verify_at(&self, visible: &File, held: &File, bytes: &[u8]) -> Result<(), Error> {
        require(identity(&visible.metadata()?) == identity(&self.dir.metadata()?))?;
        matches(visible, &self.name, held, bytes)
    }
}

pub(super) struct Barrier {
    dir: File,
    name: String,
    pending: String,
}

#[cfg(all(feature = "research-podman-create", debug_assertions))]
pub(super) enum PermitRecord {
    Absent,
    Pending(File, Vec<u8>),
    Published(File, Vec<u8>),
}

impl Barrier {
    pub(super) fn open(uid: u32) -> Result<Self, Error> {
        Self::at(directory()?, uid)
    }

    fn at(dir: File, uid: u32) -> Result<Self, Error> {
        let name = format!("{uid}.inhibited");
        Self::named(dir, name)
    }

    fn named(dir: File, name: String) -> Result<Self, Error> {
        let pending = format!(".{name}.pending");
        absent(&dir, &pending)?;
        Ok(Self { dir, name, pending })
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn acquisition(uid: u32) -> Result<Self, Error> {
        let dir = open(
            crate::linux::managed::PLANS,
            OFlags::DIRECTORY | OFlags::RDONLY,
        )?;
        let meta = dir.metadata()?;
        require(meta.uid() == 0 && meta.mode() & 0o7777 == 0o700)?;
        Self::named(dir, format!("{uid}.podman-acquisition.json"))
    }

    pub(super) fn fresh(&self) -> Result<(), Error> {
        absent(&self.dir, &self.name)
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn receipt(&self) -> Result<Self, Error> {
        self.sidecar("podman-created")
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn checkpoint(&self) -> Result<Self, Error> {
        self.sidecar("podman-stopped")
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn callback_probe(&self) -> Result<Self, Error> {
        self.sidecar("podman-callback-probe")
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn guarded_start(&self) -> Result<Self, Error> {
        self.sidecar("podman-guarded-start")
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn start_permit(&self) -> Result<Self, Error> {
        self.sidecar("podman-start-permit")
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn pending_start_abort(&self) -> Result<Self, Error> {
        self.sidecar("podman-pending-start-abort")
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn read_start_permit(&self) -> Result<PermitRecord, Error> {
        let permit = self.sidecar_path("podman-start-permit")?;
        let pending = permit.read_optional(&permit.pending)?;
        let published = permit.read_optional(&permit.name)?;
        let record = match (pending, published) {
            (None, None) => PermitRecord::Absent,
            (Some((file, bytes)), None) => PermitRecord::Pending(file, bytes),
            (None, Some((file, bytes))) => PermitRecord::Published(file, bytes),
            (Some(_), Some(_)) => return Err(Error::Approval),
        };
        self.check_start_permit(&record)?;
        Ok(record)
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    fn read_optional(&self, name: &str) -> Result<Option<(File, Vec<u8>)>, Error> {
        match protected(&self.dir, name) {
            Ok(file) => {
                let bytes = read(&file, 4096)?;
                Ok(Some((file, bytes)))
            }
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn check_start_permit(&self, record: &PermitRecord) -> Result<(), Error> {
        let permit = self.sidecar_path("podman-start-permit")?;
        require(identity(&directory()?.metadata()?) == identity(&permit.dir.metadata()?))?;
        match record {
            PermitRecord::Absent => {
                absent(&permit.dir, &permit.pending)?;
                absent(&permit.dir, &permit.name)
            }
            PermitRecord::Pending(file, bytes) => {
                absent(&permit.dir, &permit.name)?;
                matches(&permit.dir, &permit.pending, file, bytes)
            }
            PermitRecord::Published(file, bytes) => permit.verify(file, bytes),
        }
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn restore_attempt(&self, boot: &str) -> Result<Self, Error> {
        require(valid_boot(boot))?;
        self.sidecar(&format!("podman-restore-attempt.{boot}"))
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn restore_receipt(&self, boot: &str) -> Result<Self, Error> {
        require(valid_boot(boot))?;
        self.sidecar(&format!("podman-restore-receipt.{boot}"))
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    fn sidecar(&self, kind: &str) -> Result<Self, Error> {
        let result = self.sidecar_path(kind)?;
        absent(&result.dir, &result.pending)?;
        Ok(result)
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    fn sidecar_path(&self, kind: &str) -> Result<Self, Error> {
        let name = format!("{}.{kind}", self.name);
        let pending = format!(".{name}.pending");
        Ok(Self {
            dir: self.dir.try_clone()?,
            name,
            pending,
        })
    }

    pub(super) fn previous(&self) -> Result<(File, Vec<u8>), Error> {
        // The serialized plan is bounded to 64 KiB before adding the fixed
        // evidence, metadata and digest fields of the inhibited record.
        let held = protected(&self.dir, &self.name)?;
        let bytes = read(&held, 128 * 1024)?;
        self.verify(&held, &bytes)?;
        Ok((held, bytes))
    }

    pub(super) fn persist(&self, bytes: &[u8]) -> Result<File, Error> {
        self.persist_checked(bytes, || Ok(()))
    }

    pub(super) fn persist_checked(
        &self,
        bytes: &[u8],
        before_publish: impl FnOnce() -> Result<(), Error>,
    ) -> Result<File, Error> {
        let file = exclusive(&self.dir, &self.pending, bytes)?;
        before_publish()?;
        renameat_with(
            &self.dir,
            self.pending.as_str(),
            &self.dir,
            self.name.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        self.dir.sync_all()?;
        matches(&self.dir, &self.name, &file, bytes)?;
        Ok(file)
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    pub(super) fn persist_guarded(
        &self,
        bytes: &[u8],
        check: impl FnOnce() -> Result<(), Error>,
        guard: impl FnOnce() -> Result<(), Error>,
        current: impl FnOnce() -> Result<(), Error>,
    ) -> Result<File, Error> {
        self.persist_checked(bytes, || {
            check()?;
            guard()?;
            current()
        })
    }

    pub(super) fn verify(&self, held: &File, bytes: &[u8]) -> Result<(), Error> {
        require(identity(&directory()?.metadata()?) == identity(&self.dir.metadata()?))?;
        absent(&self.dir, &self.pending)?;
        matches(&self.dir, &self.name, held, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn an_interrupted_attempt_blocks_install_again() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("pd-attempt-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let marker = Attempt {
            dir: File::open(&dir).unwrap(),
            name: Attempt::name(123),
        };
        let path = dir.join(&marker.name);
        for bytes in [b"".as_slice(), b"partial"] {
            fs::write(&path, bytes).unwrap();
            assert!(absent(&marker.dir, &marker.name).is_err());
            assert!(marker.persist(b"changed").is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::remove_file(&path).unwrap();
        symlink("missing", &path).unwrap();
        assert!(absent(&marker.dir, &marker.name).is_err());
        assert!(marker.persist(b"new").is_err());
        fs::remove_file(&path).unwrap();
        let held = marker.persist(b"first").unwrap();
        assert!(marker.persist(b"concurrent").is_err());
        assert!(matches(&marker.dir, &marker.name, &held, b"changed").is_err());
        let extra = dir.join("extra");
        fs::hard_link(&path, &extra).unwrap();
        assert!(matches(&marker.dir, &marker.name, &held, b"first").is_err());
        fs::remove_file(extra).unwrap();
        drop(held); // Interrupted after publication, before or during attachment.
        assert!(marker.persist(b"retry").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn attempt_requires_the_same_visible_directory_and_leaf() {
        let sandbox = std::env::temp_dir().join(format!("pd-visible-{}", std::process::id()));
        fs::create_dir(&sandbox).unwrap();
        let dir = sandbox.join("run");
        fs::create_dir(&dir).unwrap();
        let marker = Attempt {
            dir: File::open(&dir).unwrap(),
            name: Attempt::name(123),
        };
        let held = marker.persist(b"original").unwrap();
        let verify = || marker.verify_at(&File::open(&dir).unwrap(), &held, b"original");
        verify().unwrap();
        let old = sandbox.join("old");
        fs::rename(&dir, &old).unwrap();
        fs::create_dir(&dir).unwrap();
        // Keep even the leaf inode and its single link. The parent still changed.
        fs::rename(old.join(&marker.name), dir.join(&marker.name)).unwrap();
        assert!(verify().is_err());
        fs::rename(dir.join(&marker.name), old.join(&marker.name)).unwrap();
        fs::remove_dir(&dir).unwrap();
        fs::rename(&old, &dir).unwrap();
        verify().unwrap();
        fs::rename(dir.join(&marker.name), sandbox.join("original")).unwrap();
        let replacement = marker.persist(b"original").unwrap();
        assert!(verify().is_err());
        assert!(
            marker
                .verify_at(&File::open(&dir).unwrap(), &replacement, b"original")
                .is_ok()
        );
        fs::remove_dir_all(sandbox).unwrap();
    }

    #[test]
    fn exclusive_persistence_never_adopts_an_interruption_or_a_replacement() {
        let dir = std::env::temp_dir().join(format!("palladium-barrier-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let reserve = || {
            let barrier = Barrier::at(File::open(&dir).unwrap(), 123)?;
            barrier.fresh()?;
            Ok::<_, Error>(barrier)
        };
        let barrier = reserve().unwrap();
        fs::write(dir.join(&barrier.pending), b"partial").unwrap();
        assert!(reserve().is_err());
        assert!(barrier.persist(b"new").is_err());
        assert_eq!(fs::read(dir.join(&barrier.pending)).unwrap(), b"partial");
        fs::remove_file(dir.join(&barrier.pending)).unwrap();
        let held = barrier.persist(b"original").unwrap();
        assert!(reserve().is_err());
        assert!(barrier.persist(b"other").is_err());
        assert_eq!(fs::read(dir.join(&barrier.name)).unwrap(), b"original");
        fs::remove_file(dir.join(&barrier.name)).unwrap();
        fs::write(dir.join(&barrier.name), b"original").unwrap();
        assert!(matches(&barrier.dir, &barrier.name, &held, b"original").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    #[test]
    fn interrupted_creation_cannot_reissue_or_replace_evidence() {
        let dir = std::env::temp_dir().join(format!("podman-inhibited-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let open = || Barrier::at(File::open(&dir).unwrap(), 1141);
        let once = || {
            let anchor = open()?;
            anchor.fresh()?;
            anchor.receipt()?.fresh()?;
            anchor.persist(b"intent")
        };
        drop(once().unwrap());
        // Loss before send, during send and after a lost response all look identical.
        assert!(once().is_err());
        let anchor = open().unwrap();
        let sidecar = anchor.receipt().unwrap();
        // The last check can expire while the receipt is syncing. No receipt is published.
        assert!(
            sidecar
                .persist_checked(b"partial", || {
                    assert!(dir.join(&sidecar.pending).is_file());
                    Err(Error::Approval)
                })
                .is_err()
        );
        assert!(!dir.join(&sidecar.name).exists());
        assert!(anchor.receipt().is_err());
        assert!(sidecar.persist(b"replacement").is_err());
        assert!(once().is_err());
        assert_eq!(fs::read(dir.join(&anchor.name)).unwrap(), b"intent");
        assert_eq!(fs::read(dir.join(&sidecar.pending)).unwrap(), b"partial");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    #[test]
    fn publishes_guarded_receipt_only_after_matching_sample_and_current_approval() {
        let dir = std::env::temp_dir().join(format!("podman-receipt-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        for (index, (sample, expired)) in [
            (Ok(Some(7)), false),
            (Ok(None), false),
            (Ok(Some(8)), false),
            (Err(Error::Approval), false),
            (Ok(Some(7)), true),
        ]
        .into_iter()
        .enumerate()
        {
            let anchor = Barrier::at(File::open(&dir).unwrap(), 1141 + index as u32).unwrap();
            anchor.persist(b"intent").unwrap();
            let attempt = anchor.restore_attempt(boot).unwrap();
            attempt.persist(b"attempt").unwrap();
            let receipt = anchor.restore_receipt(boot).unwrap();
            let approved = matches!(sample, Ok(Some(7))) && !expired;
            let sampled = std::cell::Cell::new(false);
            let result = receipt.persist_guarded(
                b"guarded",
                || {
                    assert_eq!(fs::read(dir.join(&receipt.pending)).unwrap(), b"guarded");
                    assert!(!dir.join(&receipt.name).exists());
                    Ok(())
                },
                || {
                    sampled.set(true);
                    require(sample? == Some(7))
                },
                || {
                    assert!(sampled.get());
                    require(!expired)
                },
            );
            assert_eq!(result.is_ok(), approved);
            if approved {
                assert_eq!(fs::read(dir.join(&receipt.name)).unwrap(), b"guarded");
                assert!(!dir.join(&receipt.pending).exists());
            } else {
                assert!(!dir.join(&receipt.name).exists());
                assert_eq!(fs::read(dir.join(&receipt.pending)).unwrap(), b"guarded");
                assert!(anchor.restore_receipt(boot).is_err());
            }
            assert_eq!(fs::read(dir.join(&anchor.name)).unwrap(), b"intent");
            assert_eq!(fs::read(dir.join(&attempt.name)).unwrap(), b"attempt");
            assert!(receipt.persist(b"replay").is_err());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(all(feature = "research-podman-create", debug_assertions))]
    #[test]
    fn restore_marks_are_distinct_per_boot_and_preserve_creation_evidence() {
        let dir = std::env::temp_dir().join(format!("podman-restore-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let anchor = Barrier::at(File::open(&dir).unwrap(), 1141).unwrap();
        anchor.persist(b"intent").unwrap();
        let created = anchor.receipt().unwrap();
        created.persist(b"created").unwrap();
        let checkpoint = anchor.checkpoint().unwrap();
        checkpoint.persist(b"stopped").unwrap();
        for boot in ["", "../restore", "aaaaaaaa-aaaa-4aaa-8aaa-AAAAAAAAAAAA"] {
            assert!(anchor.restore_attempt(boot).is_err());
            assert!(anchor.restore_receipt(boot).is_err());
        }

        let boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let attempt = anchor.restore_attempt(boot).unwrap();
        attempt.persist(b"attempt").unwrap();
        assert!(attempt.persist(b"duplicate").is_err());
        let receipt = anchor.restore_receipt(boot).unwrap();
        receipt.persist(b"receipt").unwrap();
        let next = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        anchor.restore_attempt(next).unwrap().fresh().unwrap();
        anchor.restore_receipt(next).unwrap().fresh().unwrap();
        for (mark, bytes) in [
            (anchor, b"intent".as_slice()),
            (created, b"created".as_slice()),
            (checkpoint, b"stopped".as_slice()),
            (attempt, b"attempt".as_slice()),
            (receipt, b"receipt".as_slice()),
        ] {
            assert_eq!(fs::read(dir.join(mark.name)).unwrap(), bytes);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
