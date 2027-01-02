//! Host-only Linux guard for a trusted placement supervisor.
//!
//! The caller owns start serialization, exclusive placement, runtime trust,
//! launch restrictions and draining. Inventory alone proves none of those.
#![cfg(target_os = "linux")]

mod group;
mod image_policy;
mod kernel;
mod policy;
mod redundant;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;

use palladium_firewall::contract::v2::{Rule, Target, WorkloadKind};
use sha2::{Digest, Sha256};

use crate::group::Group;
pub use crate::image_policy::verify_confirmed_image_rule;
use crate::kernel::{Egress, Pins};
use crate::policy::Policy;
use crate::redundant::Redundant;

const ROOT: &str = "/sys/fs/bpf/palladium";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("The workload identity or policy generation is incomplete.")]
    InvalidIdentity,
    #[error("The address policy is inconsistent or too large.")]
    InvalidPolicy,
    #[error("The assignment does not match a confirmed image policy.")]
    UnconfirmedImagePolicy,
    #[error("This guard requires explicit IP addresses or CIDRs.")]
    UnsupportedSite,
    #[error("The local guard installation is missing or unsafe.")]
    UnsafeHost,
    #[error("The dedicated cgroup or its guard is in use.")]
    Occupied,
    #[error("The kernel could not install or inspect the guard.")]
    Kernel,
    #[error("The current cgroup, policy or attachment differs from the expected guard.")]
    Mismatch,
    #[error("A local guard resource could not be accessed.")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Copy)]
pub enum Engine {
    Docker,
    Podman,
}

/// Supplied by a trusted local supervisor. The target includes the runtime
/// instance and deployment. The nonce is allocated before container creation.
#[derive(Clone)]
pub struct Binding {
    pub engine: Engine,
    pub owner_uid: u32,
    pub target: Target,
    pub container_id: String,
    pub nonce: [u8; 16],
    pub generation: u64,
}

fn full_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A guard never accepts a caller-selected path or cgroup ancestor.
pub struct Guard {
    binding: Binding,
    policy: Policy,
    redundant: bool,
}

/// The programs observed in one guard on this boot.
/// It carries no launch authority or proof of continuous attachment.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProgramIdentity(Programs);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Programs {
    Direct([u64; 1]),
    Redundant { attached: [u64; 2], routed: u64 },
}

impl ProgramIdentity {
    fn direct(id: u64) -> Self {
        Self(Programs::Direct([id]))
    }

    fn attached(&self) -> &[u64] {
        match &self.0 {
            Programs::Direct(ids) => ids,
            Programs::Redundant { attached, .. } => attached,
        }
    }

    /// Form a comparison value for observations of the same boot-scoped attempt.
    pub fn comparison_digest(self, attempt: &[u8; 32]) -> [u8; 32] {
        match self.0 {
            Programs::Direct([id]) => Sha256::new()
                .chain_update(b"palladium.guard.program.v1")
                .chain_update(attempt)
                .chain_update(id.to_be_bytes()),
            Programs::Redundant {
                attached: [direct, dispatcher],
                routed,
            } => Sha256::new()
                .chain_update(b"palladium.guard.program.v2")
                .chain_update(attempt)
                .chain_update(direct.to_be_bytes())
                .chain_update(dispatcher.to_be_bytes())
                .chain_update(routed.to_be_bytes()),
        }
        .finalize()
        .into()
    }
}

/// Hold this across a single trusted launch. The pin and attachment survive drop.
#[must_use]
pub struct Admission {
    group: Group,
    program: ProgramIdentity,
}

impl Admission {
    /// Return the sampled program identity of the admitted guard.
    pub fn program_identity(&self) -> ProgramIdentity {
        self.program
    }
}

impl Guard {
    /// Validate the address rule before a supervisor commits a workload operation.
    pub fn validate_rule(rule: &Rule) -> Result<(), Error> {
        Policy::compile(rule).map(drop)
    }

    pub fn new(binding: Binding, rule: &Rule) -> Result<Self, Error> {
        if binding.target.kind != WorkloadKind::Container
            || !full_id(&binding.target.id)
            || !full_id(&binding.container_id)
            || binding.nonce == [0; 16]
            || binding.generation == 0
            || binding.owner_uid == u32::MAX
        {
            return Err(Error::InvalidIdentity);
        }
        Ok(Self {
            binding,
            policy: Policy::compile(rule)?,
            redundant: false,
        })
    }

    /// Opt in to the experimental direct and dispatched guard for a fresh parent.
    pub fn new_redundant(binding: Binding, rule: &Rule) -> Result<Self, Error> {
        let mut guard = Self::new(binding, rule)?;
        guard.redundant = true;
        Ok(guard)
    }

    pub fn slice(nonce: [u8; 16]) -> String {
        format!("palladium{}.slice", hex(&nonce))
    }

    fn pins(&self, inode: u64) -> Pins {
        let binding = &self.binding;
        let mut hash = Sha256::new();
        hash.update(if self.redundant {
            b"palladium.guard.v2"
        } else {
            b"palladium.guard.v1"
        });
        hash.update([match binding.engine {
            Engine::Docker => 1,
            Engine::Podman => 2,
        }]);
        hash.update(binding.owner_uid.to_be_bytes());
        hash.update(binding.target.id.as_bytes());
        hash.update(binding.container_id.as_bytes());
        hash.update(binding.nonce);
        hash.update(binding.generation.to_be_bytes());
        hash.update(inode.to_be_bytes());
        self.policy.digest(&mut hash);
        let directory = format!("{ROOT}/{}", hex(&binding.nonce));
        Pins {
            program: format!("{directory}/{}", hex(&hash.finalize())),
            prefixes: format!("{directory}/prefixes"),
            directory,
        }
    }

    // A failed setup may leave partial pins. Never overwrite or adopt those
    // resources, and never detach in a failure path.
    pub fn install(&self) -> Result<(), Error> {
        self.install_on(None)
    }

    /// Require the same parent pinned before persisting an inhibited assignment.
    /// The caller cannot select its location or override any install check.
    pub fn install_pinned(&self, parent: &fs::File) -> Result<(), Error> {
        self.install_on(Some(parent))
    }

    fn install_on(&self, parent: Option<&fs::File>) -> Result<(), Error> {
        let group = Group::open(&self.binding)?;
        if let Some(parent) = parent {
            group.check_parent(parent)?;
        }
        group.require_empty()?;
        kernel::require_unclaimed(&group.file)?;
        let pins = self.pins(group.inode);
        if self.redundant {
            return Redundant::new(&pins).install(&group, &self.policy);
        }
        DirBuilder::new().mode(0o700).create(&pins.directory)?;
        pins.install(&group.file, &self.policy)?;
        group.recheck()?;
        group.require_empty()
    }

    fn verified(&self) -> Result<(Group, Pins, ProgramIdentity), Error> {
        let group = Group::open(&self.binding)?;
        let pins = self.pins(group.inode);
        let program = self.verify_attachment(&group, &pins)?;
        Ok((group, pins, program))
    }

    fn verify_attachment(&self, group: &Group, pins: &Pins) -> Result<ProgramIdentity, Error> {
        group::private_directory(&pins.directory)?;
        let program = if self.redundant {
            Redundant::new(pins).verify(group, &self.policy)?
        } else {
            ProgramIdentity::direct(pins.verified_id(&group.file, &self.policy)?)
        };
        group.recheck()?;
        Ok(program)
    }

    /// Check the live guard while the workload may be running.
    pub fn verify(&self) -> Result<(), Error> {
        self.verified().map(|_| ())
    }

    /// Recheck the programs observed earlier on the guarded parent.
    pub fn verify_program(&self, expected: ProgramIdentity) -> Result<(), Error> {
        if self.verified()?.2 != expected {
            return Err(Error::Mismatch);
        }
        Ok(())
    }

    /// Verify the direct rootful Docker guard and sole effective egress on
    /// the exact scope recorded by the caller's OCI placement check.
    pub fn verify_docker_init(&self, inode: u64) -> Result<(), Error> {
        self.docker_init_program(inode).map(|_| ())
    }

    /// Identify the direct guard verified on the exact rootful Docker init scope.
    pub fn docker_init_program(&self, inode: u64) -> Result<ProgramIdentity, Error> {
        if self.redundant
            || self.binding.owner_uid != 0
            || !matches!(self.binding.engine, Engine::Docker)
        {
            return Err(Error::InvalidIdentity);
        }
        self.init_egress(inode, Egress::Sole)
    }

    /// Snapshot of the rootful Podman guard and the effective egress programs
    /// on its fixed init cgroup. The caller verifies the live init.
    pub fn verify_podman_init(&self, inode: u64) -> Result<ProgramIdentity, Error> {
        if self.binding.owner_uid != 0 || !matches!(self.binding.engine, Engine::Podman) {
            return Err(Error::InvalidIdentity);
        }
        self.init_egress(inode, Egress::Sole)
    }

    /// Require the direct guard on the exact delegated Docker scope.
    /// Other inherited egress filters can remain effective alongside it.
    pub fn verify_rootless_docker(&self, inode: u64) -> Result<(), Error> {
        if self.redundant
            || self.binding.owner_uid == 0
            || !matches!(self.binding.engine, Engine::Docker)
        {
            return Err(Error::InvalidIdentity);
        }
        self.init_egress(inode, Egress::Required).map(|_| ())
    }

    /// Require the direct guard on a delegated Podman init. Ancestor filters
    /// can also be effective on the owner's cgroup hierarchy.
    pub fn verify_rootless_podman(&self, inode: u64) -> Result<(), Error> {
        if self.redundant
            || self.binding.owner_uid == 0
            || !matches!(self.binding.engine, Engine::Podman)
        {
            return Err(Error::InvalidIdentity);
        }
        self.init_egress(inode, Egress::Required).map(|_| ())
    }

    /// Recheck the broker's original admission as the prepared Podman init populates the parent.
    pub fn recheck_rootless_podman_created(
        &self,
        admission: &Admission,
        inode: u64,
    ) -> Result<(), Error> {
        self.recheck_rootless_podman_init_on(admission, None, inode)
    }

    /// Verify a prepared rootless Podman init under the original pinned admission.
    /// Keep the admission lock held as the parent changes from empty to populated.
    pub fn recheck_rootless_podman_init(
        &self,
        admission: &Admission,
        parent: &fs::File,
        inode: u64,
    ) -> Result<(), Error> {
        self.recheck_rootless_podman_init_on(admission, Some(parent), inode)
    }

    fn recheck_rootless_podman_init_on(
        &self,
        admission: &Admission,
        parent: Option<&fs::File>,
        inode: u64,
    ) -> Result<(), Error> {
        if self.redundant
            || self.binding.owner_uid == 0
            || !matches!(self.binding.engine, Engine::Podman)
            || inode == 0
        {
            return Err(Error::InvalidIdentity);
        }
        let expected = admission.program;
        let group = &admission.group;
        group.check_binding(&self.binding)?;
        let pins = self.pins(group.inode);
        for _ in 0..2 {
            if let Some(parent) = parent {
                group.check_parent(parent)?;
            }
            let child = group.init(&self.binding, inode)?;
            if self.verify_attachment(group, &pins)? != expected {
                return Err(Error::Mismatch);
            }
            kernel::verify_effective(&child, expected.attached(), Egress::Required)?;
        }
        Ok(())
    }

    fn init_egress(&self, inode: u64, mode: Egress) -> Result<ProgramIdentity, Error> {
        if inode == 0 {
            return Err(Error::InvalidIdentity);
        }
        let group = Group::open(&self.binding)?;
        let pins = self.pins(group.inode);
        let child = group.init(&self.binding, inode)?;
        let program = self.verify_attachment(&group, &pins)?;
        kernel::verify_effective(&child, program.attached(), mode)?;
        group::private_directory(&pins.directory)?;
        if mode == Egress::Sole && self.verify_attachment(&group, &pins)? != program {
            return Err(Error::Mismatch);
        }
        let current_child = group.init(&self.binding, inode)?;
        if mode == Egress::Sole {
            // Recheck effective egress on the reopened child after verifying the parent.
            kernel::verify_effective(&current_child, program.attached(), mode)?;
        }
        Ok(program)
    }

    /// Verify the same guarded parent just before a start or explicit restart.
    pub fn admit(&self) -> Result<Admission, Error> {
        self.admit_on(None)
    }

    /// Verify an empty guard against a parent already pinned by the supervisor.
    pub fn admit_pinned(&self, parent: &fs::File) -> Result<Admission, Error> {
        self.admit_on(Some(parent))
    }

    /// Hold the current rootless Podman guard while observing a retained init.
    /// A populated parent provides no launch authority.
    pub fn observe_rootless_podman_guard(&self, parent: &fs::File) -> Result<Admission, Error> {
        if self.redundant
            || self.binding.owner_uid == 0
            || !matches!(self.binding.engine, Engine::Podman)
        {
            return Err(Error::InvalidIdentity);
        }
        let (group, _, program) = self.verified()?;
        group.check_parent(parent)?;
        Ok(Admission { group, program })
    }

    /// Recheck the same attachments and empty pinned parent while holding admission.
    pub fn recheck_pinned_admission(
        &self,
        admission: &Admission,
        parent: &fs::File,
    ) -> Result<(), Error> {
        self.recheck_admission_on(admission, Some(parent))
    }

    /// Recheck the same attachments and empty parent without reacquiring its lock.
    pub fn recheck_admission(&self, admission: &Admission) -> Result<(), Error> {
        self.recheck_admission_on(admission, None)
    }

    fn recheck_admission_on(
        &self,
        admission: &Admission,
        parent: Option<&fs::File>,
    ) -> Result<(), Error> {
        self.recheck_held_program(admission, parent)?;
        admission.group.require_empty()
    }

    /// Recheck the observed program and parent without requiring an empty cgroup.
    pub fn recheck_observed_podman_guard(
        &self,
        admission: &Admission,
        parent: &fs::File,
    ) -> Result<(), Error> {
        if self.redundant
            || self.binding.owner_uid == 0
            || !matches!(self.binding.engine, Engine::Podman)
        {
            return Err(Error::InvalidIdentity);
        }
        self.recheck_held_program(admission, Some(parent))
    }

    fn recheck_held_program(
        &self,
        admission: &Admission,
        parent: Option<&fs::File>,
    ) -> Result<(), Error> {
        let expected = admission.program;
        let group = &admission.group;
        group.check_binding(&self.binding)?;
        if let Some(parent) = parent {
            group.check_parent(parent)?;
        }
        if self.verify_attachment(group, &self.pins(group.inode))? != expected {
            return Err(Error::Mismatch);
        }
        Ok(())
    }

    fn admit_on(&self, parent: Option<&fs::File>) -> Result<Admission, Error> {
        let (group, _, program) = self.verified()?;
        if let Some(parent) = parent {
            group.check_parent(parent)?;
        }
        group.require_empty()?;
        Ok(Admission { group, program })
    }

    /// The supervisor must first inhibit starts and drain all workload sockets.
    pub fn retire(&self) -> Result<(), Error> {
        if self.redundant {
            let group = Group::open(&self.binding)?;
            let pins = self.pins(group.inode);
            group::private_directory(&pins.directory)?;
            return Redundant::new(&pins).retire(&group, &self.policy);
        }
        let (group, pins, _) = self.verified()?;
        retire_single(
            || group.require_empty(),
            || pins.detach(&group.file),
            || {
                fs::remove_file(&pins.program)?;
                fs::remove_file(&pins.prefixes)?;
                fs::remove_file(format!("{}/counts", pins.directory))?;
                fs::remove_dir(&pins.directory)?;
                Ok(())
            },
        )
    }
}

fn retire_single(
    require_empty: impl Fn() -> Result<(), Error>,
    detach: impl FnOnce() -> Result<(), Error>,
    remove_pins: impl FnOnce() -> Result<(), Error>,
) -> Result<(), Error> {
    require_empty()?;
    detach()?;
    require_empty()?;
    remove_pins()
}

#[cfg(test)]
mod tests {
    use super::*;
    use palladium_firewall::rules::Mode;

    #[test]
    fn preserves_single_guard_pins_if_parent_changes_during_retirement() {
        use std::cell::Cell;

        let detached = Cell::new(false);
        let result = retire_single(
            || {
                if detached.get() {
                    return Err(Error::Occupied);
                }
                Ok(())
            },
            || {
                detached.set(true);
                Ok(())
            },
            || panic!("preserve the guard pins when the parent is no longer empty"),
        );
        assert!(matches!(result, Err(Error::Occupied)));
        assert!(detached.get());
    }

    fn fixture() -> (Binding, Rule) {
        (
            Binding {
                engine: Engine::Docker,
                owner_uid: 1000,
                target: Target {
                    kind: WorkloadKind::Container,
                    id: "a".repeat(64),
                },
                container_id: "b".repeat(64),
                nonce: [1; 16],
                generation: 1,
            },
            Rule {
                mode: Mode::Block,
                sites: vec![],
            },
        )
    }

    #[test]
    fn recorded_guard_comparison_varies_with_program_and_attempt() {
        let program = ProgramIdentity::direct(91);
        let attempt = [3; 32];
        let original = program.comparison_digest(&attempt);
        assert_eq!(original, program.comparison_digest(&attempt));
        assert_ne!(
            original,
            ProgramIdentity::direct(92).comparison_digest(&attempt)
        );
        assert_ne!(original, program.comparison_digest(&[4; 32]));
    }

    #[test]
    fn redundant_comparison_binds_all_three_programs() {
        let attempt = [3; 32];
        let compare = |attached, routed| {
            ProgramIdentity(Programs::Redundant { attached, routed }).comparison_digest(&attempt)
        };
        let original = compare([91, 92], 93);
        assert_ne!(original, compare([90, 92], 93));
        assert_ne!(original, compare([91, 90], 93));
        assert_ne!(original, compare([91, 92], 90));
        assert_ne!(
            original,
            ProgramIdentity::direct(91).comparison_digest(&attempt)
        );
    }

    #[test]
    fn docker_init_requires_direct_rootful_docker_and_a_child_inode() {
        let (mut binding, rule) = fixture();
        let delegated = Guard::new(binding.clone(), &rule).unwrap();
        binding.owner_uid = 0;
        let docker = Guard::new(binding.clone(), &rule).unwrap();
        let redundant = Guard::new_redundant(binding.clone(), &rule).unwrap();
        binding.engine = Engine::Podman;
        let podman = Guard::new(binding, &rule).unwrap();
        for (guard, inode) in [(delegated, 7), (redundant, 7), (podman, 7), (docker, 0)] {
            assert!(matches!(
                guard.verify_docker_init(inode),
                Err(Error::InvalidIdentity)
            ));
        }
    }

    #[test]
    fn child_observation_requires_rootful_podman_and_a_child_inode() {
        let (mut binding, rule) = fixture();
        binding.owner_uid = 0;
        let docker = Guard::new(binding.clone(), &rule).unwrap();
        binding.engine = Engine::Podman;
        let redundant = Guard::new_redundant(binding.clone(), &rule).unwrap();
        binding.owner_uid = 1000;
        let rootless = Guard::new(binding, &rule).unwrap();
        for (guard, inode) in [(docker, 7), (redundant, 0), (rootless, 7)] {
            assert!(matches!(
                guard.verify_podman_init(inode),
                Err(Error::InvalidIdentity)
            ));
        }
    }

    #[test]
    fn delegated_docker_requires_a_direct_docker_guard_and_child_inode() {
        let (mut binding, rule) = fixture();
        let delegated = Guard::new(binding.clone(), &rule).unwrap();
        let redundant = Guard::new_redundant(binding.clone(), &rule).unwrap();
        binding.owner_uid = 0;
        let rootful = Guard::new(binding.clone(), &rule).unwrap();
        binding.owner_uid = 1000;
        binding.engine = Engine::Podman;
        let podman = Guard::new(binding, &rule).unwrap();
        for (guard, inode) in [(podman, 7), (redundant, 7), (rootful, 7), (delegated, 0)] {
            assert!(matches!(
                guard.verify_rootless_docker(inode),
                Err(Error::InvalidIdentity)
            ));
        }
    }

    #[test]
    fn delegated_check_rejects_other_bindings_and_missing_child() {
        let (mut binding, rule) = fixture();
        let docker = Guard::new(binding.clone(), &rule).unwrap();
        binding.engine = Engine::Podman;
        let redundant = Guard::new_redundant(binding.clone(), &rule).unwrap();
        let delegated = Guard::new(binding.clone(), &rule).unwrap();
        binding.owner_uid = 0;
        let rootful = Guard::new(binding, &rule).unwrap();
        for (guard, inode) in [(docker, 7), (redundant, 7), (rootful, 7), (delegated, 0)] {
            assert!(matches!(
                guard.verify_rootless_podman(inode),
                Err(Error::InvalidIdentity)
            ));
        }
    }

    #[test]
    fn rejects_missing_or_invalid_binding() {
        let (binding, rule) = fixture();
        for candidate in [
            Binding {
                nonce: [0; 16],
                ..binding.clone()
            },
            Binding {
                owner_uid: u32::MAX,
                ..binding.clone()
            },
            Binding {
                generation: 0,
                ..binding.clone()
            },
            Binding {
                container_id: "name".into(),
                ..binding.clone()
            },
            Binding {
                target: Target {
                    kind: WorkloadKind::Application,
                    id: "a".repeat(64),
                },
                ..binding.clone()
            },
            Binding {
                target: Target {
                    kind: WorkloadKind::Container,
                    id: "../".into(),
                },
                ..binding.clone()
            },
        ] {
            assert!(matches!(
                Guard::new(candidate, &rule),
                Err(Error::InvalidIdentity)
            ));
        }
    }

    #[test]
    fn redundant_mode_uses_the_same_exclusive_directory_and_a_separate_binding() {
        let (binding, rule) = fixture();
        let original = Guard::new(binding.clone(), &rule).unwrap().pins(12);
        let redundant = Guard::new_redundant(binding, &rule).unwrap().pins(12);
        assert_eq!(original.directory, redundant.directory);
        assert_ne!(original.program, redundant.program);
    }

    #[test]
    fn pin_binds_placement_and_policy() {
        let (binding, rule) = fixture();
        let guard = Guard::new(binding.clone(), &rule).unwrap();
        let expected = guard.pins(12).program;
        assert_ne!(guard.pins(13).program, expected);
        for candidate in [
            Binding {
                nonce: [2; 16],
                ..binding.clone()
            },
            Binding {
                owner_uid: 1001,
                ..binding.clone()
            },
            Binding {
                generation: 2,
                ..binding.clone()
            },
            Binding {
                container_id: "c".repeat(64),
                ..binding.clone()
            },
            Binding {
                engine: Engine::Podman,
                ..binding.clone()
            },
            Binding {
                target: Target {
                    kind: WorkloadKind::Container,
                    id: "d".repeat(64),
                },
                ..binding.clone()
            },
        ] {
            assert_ne!(
                Guard::new(candidate, &rule).unwrap().pins(12).program,
                expected
            );
        }
        let other = Rule {
            mode: Mode::Allow,
            sites: vec![],
        };
        assert_ne!(
            Guard::new(binding, &other).unwrap().pins(12).program,
            expected
        );
    }
}
