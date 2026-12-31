//! Unit-tested reservation semantics. A placeholder and a binding do not authorize a mount or start.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::ptr;

use palladium_firewall::contract::v2::{Rule, Target, WorkloadKind};
use palladium_firewall::rules::Mode as RuleMode;
use rustix::fs::{Mode, OFlags, ResolveFlags, fchmod, mkdirat, openat2};
use rustix::io::Errno;

use crate::linux::incarnation::Generation;
use crate::linux::netns_probe::present::shared::{target, token_name};
use crate::linux::peer::{self, identity};
use crate::linux::store::Plan;
use crate::linux::{Engine, Error, owner};

pub(super) struct Supervisor<'a> {
    root: &'a File,
    uid: u32,
    gid: u32,
}

impl<'a> Supervisor<'a> {
    pub(super) fn host_root(root: &'a File) -> Self {
        Self {
            root,
            uid: 0,
            gid: 0,
        }
    }

    fn check_directory(&self, dir: &File, created: bool) -> Result<(), Error> {
        let metadata = dir.metadata()?;
        if !metadata.is_dir() || metadata.uid() != self.uid || metadata.gid() != self.gid {
            return Err(Error::Approval);
        }
        if created {
            fchmod(dir, Mode::from_raw_mode(0o755))?;
        } else if metadata.mode() & 0o7777 != 0o755 {
            return Err(Error::Approval);
        }
        Ok(())
    }

    fn directory(&self, parent: &File, name: &str, create: bool) -> Result<File, Error> {
        if create {
            mkdirat(parent, name, Mode::from_raw_mode(0o755))?;
        }
        let dir = open(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        self.check_directory(&dir, create)?;
        Ok(dir)
    }

    fn placeholder(&self, token: &File, create: bool) -> Result<File, Error> {
        let mode = Mode::from_raw_mode(0o444);
        let flags = OFlags::RDONLY | OFlags::NONBLOCK;
        let file = if create {
            let file = open(token, "net", flags | OFlags::CREATE | OFlags::EXCL, mode)?;
            fchmod(&file, mode)?;
            file
        } else {
            open(token, "net", flags, Mode::empty())?
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != self.uid
            || metadata.gid() != self.gid
            || metadata.mode() & 0o7777 != 0o444
            || metadata.nlink() != 1
            || metadata.len() != 0
        {
            return Err(Error::Approval);
        }
        Ok(file)
    }
}

fn open(parent: &File, name: &str, flags: OFlags, mode: Mode) -> Result<File, Error> {
    Ok(openat2(
        parent,
        name,
        flags | OFlags::CLOEXEC,
        mode,
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?
    .into())
}

pub(super) struct Reservation<'a> {
    supervisor: &'a Supervisor<'a>,
    owner_uid: u32,
    nonce: [u8; 16],
    base: File,
    owner: File,
    token: File,
    placeholder: File,
}

impl<'a> Reservation<'a> {
    pub(super) fn allocate(supervisor: &'a Supervisor<'a>, owner_uid: u32) -> Result<Self, Error> {
        let mut nonce = [0; 16];
        peer::open("/dev/urandom", OFlags::RDONLY)?.read_exact(&mut nonce)?;
        Self::reserve(supervisor, owner_uid, nonce)
    }

    fn reserve(
        supervisor: &'a Supervisor<'a>,
        owner_uid: u32,
        nonce: [u8; 16],
    ) -> Result<Self, Error> {
        if !owner(owner_uid) || nonce == [0; 16] {
            return Err(Error::Approval);
        }
        supervisor.check_directory(supervisor.root, false)?;
        let base = supervisor.directory(supervisor.root, "netns", false)?;
        let owner_name = owner_uid.to_string();
        let owner = match supervisor.directory(&base, &owner_name, true) {
            Err(Error::Io(error)) if error.raw_os_error() == Some(Errno::EXIST.raw_os_error()) => {
                supervisor.directory(&base, &owner_name, false)?
            }
            result => result?,
        };
        let token = supervisor.directory(&owner, &token_name(nonce), true)?;
        let placeholder = supervisor.placeholder(&token, true)?;
        let result = Self {
            supervisor,
            owner_uid,
            nonce,
            base,
            owner,
            token,
            placeholder,
        };
        result.recheck()?;
        Ok(result)
    }

    pub(super) fn nonce(&self) -> [u8; 16] {
        self.nonce
    }

    pub(super) fn path(&self) -> String {
        target(self.owner_uid, self.nonce)
    }

    pub(super) fn verify_placeholder(&self, observed: &File) -> Result<(), Error> {
        self.recheck()?;
        if identity(&self.placeholder.metadata()?) != identity(&observed.metadata()?) {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(super) fn check_exclusive_binding(self) {
        let plan = fixture_plan(self.owner_uid, self.nonce);
        self.check_binding(&plan, "owner");
    }

    pub(super) fn check_binding(self, plan: &Plan, instance: &str) {
        let supervisor = self.supervisor;
        assert!(matches!(
            Self::reserve(supervisor, self.owner_uid, self.nonce),
            Err(Error::Io(error)) if error.raw_os_error() == Some(Errno::EXIST.raw_os_error())
        ));
        let mut substitute = fixture_plan(self.owner_uid, self.nonce);
        substitute.target.clone_from(&plan.target);
        substitute.home.clone_from(&plan.home);
        substitute.container_id = if plan.container_id == "c".repeat(64) {
            "d"
        } else {
            "c"
        }
        .repeat(64);
        let broker = [2; 16];
        let subject = Subject { plan, instance };
        let bound = self.bind(subject, broker).unwrap();
        assert_eq!(
            bound
                .broker_status(Some(supervisor), subject, broker)
                .unwrap(),
            BrokerStatus::Current
        );
        assert!(
            bound
                .broker_status(
                    Some(supervisor),
                    Subject {
                        plan: &substitute,
                        instance
                    },
                    broker
                )
                .is_err()
        );
    }

    fn recheck(&self) -> Result<(), Error> {
        let supervisor = self.supervisor;
        supervisor.check_directory(supervisor.root, false)?;
        let base = supervisor.directory(supervisor.root, "netns", false)?;
        let owner = supervisor.directory(&base, &self.owner_uid.to_string(), false)?;
        let token = supervisor.directory(&owner, &token_name(self.nonce), false)?;
        let placeholder = supervisor.placeholder(&token, false)?;
        for (original, current) in [
            (&self.base, base),
            (&self.owner, owner),
            (&self.token, token),
            (&self.placeholder, placeholder),
        ] {
            if identity(&original.metadata()?) != identity(&current.metadata()?) {
                return Err(Error::Approval);
            }
        }
        Ok(())
    }

    pub(super) fn bind(
        self,
        subject: Subject<'a>,
        broker: Generation,
    ) -> Result<BoundReservation<'a>, Error> {
        if subject.plan.engine != Engine::Podman
            || subject.plan.owner_uid != self.owner_uid
            || subject.plan.nonce != self.nonce
            || subject.instance.is_empty()
            || broker == [0; 16]
        {
            return Err(Error::Approval);
        }
        subject.plan.guard()?;
        self.recheck()?;
        Ok(BoundReservation {
            reservation: self,
            subject,
            broker,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Subject<'a> {
    pub(super) plan: &'a Plan,
    pub(super) instance: &'a str,
}

impl<'a> Subject<'a> {
    fn fixture(plan: &'a Plan) -> Self {
        Self {
            plan,
            instance: "owner",
        }
    }

    fn matches(&self, other: Self) -> bool {
        let (original, current) = (self.plan, other.plan);
        self.instance == other.instance
            && original.engine == current.engine
            && original.owner_uid == current.owner_uid
            && original.target == current.target
            && original.container_id == current.container_id
            && original.nonce == current.nonce
            && original.generation == current.generation
            && original.rule == current.rule
            && original.home == current.home
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BrokerStatus {
    Current,
    Stale,
}

pub(super) struct BoundReservation<'a> {
    pub(super) reservation: Reservation<'a>,
    subject: Subject<'a>,
    broker: Generation,
}

impl BoundReservation<'_> {
    pub(super) fn check(&self, subject: Subject<'_>, broker: Generation) {
        assert_eq!(
            self.broker_status(Some(self.reservation.supervisor), subject, broker)
                .unwrap(),
            BrokerStatus::Current
        );
    }

    fn broker_status(
        &self,
        supervisor: Option<&Supervisor<'_>>,
        subject: Subject<'_>,
        broker: Generation,
    ) -> Result<BrokerStatus, Error> {
        if !supervisor.is_some_and(|supervisor| ptr::eq(supervisor, self.reservation.supervisor))
            || !self.subject.matches(subject)
            || broker == [0; 16]
        {
            return Err(Error::Approval);
        }
        self.reservation.recheck()?;
        Ok(if self.broker == broker {
            BrokerStatus::Current
        } else {
            BrokerStatus::Stale
        })
    }
}

pub(super) fn fixture_plan(owner_uid: u32, nonce: [u8; 16]) -> Plan {
    Plan {
        engine: Engine::Podman,
        owner_uid,
        home: "/home/fixture".into(),
        target: Target {
            kind: WorkloadKind::Container,
            id: "a".repeat(64),
        },
        container_id: "b".repeat(64),
        nonce,
        generation: 1,
        image_policy: None,
        rule: Rule {
            mode: RuleMode::Block,
            sites: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use rustix::process::{getegid, geteuid};

    use crate::linux::netns_probe::reservation::{
        BrokerStatus, Reservation, Subject, Supervisor, fixture_plan,
    };
    use crate::linux::store::Plan;
    use crate::linux::{Engine, ROOT};

    const OWNER: u32 = 1000;
    const NONCE: [u8; 16] = [1; 16];
    const BROKER: [u8; 16] = [2; 16];

    struct Scratch {
        path: PathBuf,
        root: File,
    }

    impl Scratch {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("palladium-netns-{tag}-{}", std::process::id()));
            fs::create_dir(&path).unwrap();
            let root = File::open(&path).unwrap();
            let result = Self { path, root };
            fs::set_permissions(&result.path, Permissions::from_mode(0o755)).unwrap();
            let base = result.path.join("netns");
            fs::create_dir(&base).unwrap();
            fs::set_permissions(base, Permissions::from_mode(0o755)).unwrap();
            result
        }

        fn supervisor(&self) -> Supervisor<'_> {
            Supervisor {
                root: &self.root,
                uid: geteuid().as_raw(),
                gid: getegid().as_raw(),
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn plan(nonce: [u8; 16]) -> Plan {
        fixture_plan(OWNER, nonce)
    }

    #[test]
    fn allocates_an_exclusive_readable_placeholder_without_reusing_a_token() {
        let scratch = Scratch::new("exclusive");
        let supervisor = scratch.supervisor();
        let reservation = Reservation::reserve(&supervisor, OWNER, NONCE).unwrap();
        assert_eq!(
            reservation.path(),
            format!("{ROOT}/netns/{OWNER}/{}/net", "01".repeat(16))
        );
        assert!(Reservation::reserve(&supervisor, OWNER, NONCE).is_err());
        reservation.recheck().unwrap();
        let fresh = Reservation::allocate(&supervisor, OWNER).unwrap();
        assert_ne!(fresh.path(), reservation.path());
        assert!(Reservation::reserve(&supervisor, 0, [3; 16]).is_err());
        assert!(Reservation::reserve(&supervisor, OWNER, [0; 16]).is_err());
    }

    #[test]
    fn rejects_a_symlink_hard_link_or_replaced_placeholder() {
        let scratch = Scratch::new("paths");
        let supervisor = scratch.supervisor();
        let reservation = Reservation::reserve(&supervisor, OWNER, NONCE).unwrap();
        let path = scratch.path.join(
            reservation
                .path()
                .strip_prefix(&format!("{ROOT}/"))
                .unwrap(),
        );
        let link = path.with_file_name("another-name");
        fs::hard_link(&path, &link).unwrap();
        assert!(reservation.recheck().is_err());
        fs::remove_file(&link).unwrap();
        reservation.recheck().unwrap();
        fs::rename(&path, &link).unwrap();
        File::create(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o444)).unwrap();
        assert!(reservation.recheck().is_err());
        symlink(
            scratch.path.join("netns/1000"),
            scratch.path.join("netns/1001"),
        )
        .unwrap();
        assert!(Reservation::reserve(&supervisor, 1001, [4; 16]).is_err());
    }

    #[test]
    fn binds_once_to_the_exact_podman_owner_and_subject() {
        let scratch = Scratch::new("subject");
        let supervisor = scratch.supervisor();
        let mut wrong_owner = plan([4; 16]);
        wrong_owner.owner_uid += 1;
        let mut docker = plan([5; 16]);
        docker.engine = Engine::Docker;
        let wrong_nonce = plan([6; 16]);
        for (nonce, other) in [
            ([4; 16], wrong_owner),
            ([5; 16], docker),
            ([7; 16], wrong_nonce),
        ] {
            let reservation = Reservation::reserve(&supervisor, OWNER, nonce).unwrap();
            assert!(reservation.bind(Subject::fixture(&other), BROKER).is_err());
            assert!(Reservation::reserve(&supervisor, OWNER, nonce).is_err());
        }
        let original = plan(NONCE);
        let subject = Subject::fixture(&original);
        let reservation = Reservation::reserve(&supervisor, OWNER, NONCE).unwrap();
        let bound = reservation.bind(subject, BROKER).unwrap();
        let mut replacement = plan(NONCE);
        replacement.container_id = "c".repeat(64);
        let mut different_target = plan(NONCE);
        different_target.target.id = "c".repeat(64);
        let mut different_generation = plan(NONCE);
        different_generation.generation += 1;
        for (current, instance) in [
            (&replacement, "owner"),
            (&different_target, "owner"),
            (&different_generation, "owner"),
            (&original, "another-instance"),
        ] {
            let current = Subject {
                plan: current,
                instance,
            };
            assert!(
                bound
                    .broker_status(Some(&supervisor), current, BROKER)
                    .is_err()
            );
        }
    }

    #[test]
    fn distinguishes_a_stale_broker_from_lost_or_replaced_supervision() {
        let scratch = Scratch::new("authority");
        let supervisor = scratch.supervisor();
        let same_files_new_supervisor = scratch.supervisor();
        let approved = plan(NONCE);
        let subject = Subject::fixture(&approved);
        let bound = Reservation::reserve(&supervisor, OWNER, NONCE)
            .unwrap()
            .bind(subject, BROKER)
            .unwrap();
        let status = |broker| bound.broker_status(Some(&supervisor), subject, broker);
        assert_eq!(status(BROKER).unwrap(), BrokerStatus::Current);
        assert_eq!(status([9; 16]).unwrap(), BrokerStatus::Stale);
        assert!(status([0; 16]).is_err());
        assert!(bound.broker_status(None, subject, [9; 16]).is_err());
        assert!(
            bound
                .broker_status(Some(&same_files_new_supervisor), subject, [9; 16])
                .is_err()
        );
        fs::rename(
            scratch.path.join("netns"),
            scratch.path.join("retired-netns"),
        )
        .unwrap();
        assert!(status([9; 16]).is_err());
    }
}
