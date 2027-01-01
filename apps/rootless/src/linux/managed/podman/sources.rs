use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::time::Instant;

use palladium_firewall::{contract::v2::Rule, image_repository::ImageRepository};
use palladium_firewall_inventory::{PodmanApproval, config::identifier};
use rustix::fs::OFlags;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::linux::managed::barrier::Barrier;
use crate::linux::managed::podman::acquisition::Acquisition;
use crate::linux::managed::podman::launcher::{self, Launcher, Reservation, RetainedNamespace};
use crate::linux::managed::podman::{GUARDED_CREATE_OPERATION, RETAINED_CREATE_OPERATION};
use crate::linux::managed::{
    INVENTORY, MANAGED, PLANS, account, executable, require, require_manual_wrapper, roots,
};
use crate::linux::peer::{identity, open};
use crate::linux::store::{boot, private, read};
use crate::linux::{Error, WRAPPER, incarnation};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    version: u8,
    operation: String,
    owner_uid: u32,
    instance: String,
    pub(super) deployment: String,
    pub(super) generation: u64,
    pub(super) boot_id: String,
    issued_uptime: u64,
    expires_uptime: u64,
    pub(super) launcher: Launcher,
    reservation: Option<Reservation>,
    pub(super) guard_rule: Option<Rule>,
    pub(super) prior_intent_sha256: Option<[u8; 32]>,
    approval_sha256: [u8; 32],
    acquisition_sha256: Option<[u8; 32]>,
    inventory_sha256: [u8; 32],
    managed_sha256: [u8; 32],
}

impl Plan {
    pub(super) fn is_guarded_create(&self) -> bool {
        self.version == 2
            && matches!(
                self.operation.as_str(),
                GUARDED_CREATE_OPERATION | RETAINED_CREATE_OPERATION
            )
    }

    pub(super) fn permits_acquisition(&self) -> bool {
        self.version == 2 && self.acquisition_sha256.is_none()
    }

    fn pin(path: String, uid: u32, instance: &str) -> Result<(Held, Self), Error> {
        let held = Held::pin(path, 16 * 1024)?;
        let plan = Self::parse(&held.bytes, uid, instance)?;
        Ok((held, plan))
    }

    pub(super) fn parse(bytes: &[u8], uid: u32, instance: &str) -> Result<Self, Error> {
        let shape: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
        require(shape.is_object() && shape["launcher"].is_object())?;
        let plan: Self = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
        let guard_rule = shape.get("guard_rule");
        let has_guard_rule = guard_rule.is_some_and(serde_json::Value::is_object);
        let has_prior_intent = shape.get("prior_intent_sha256").is_some();
        let has_acquisition = shape.get("acquisition_sha256").is_some();
        let supported = match (plan.version, plan.operation.as_str()) {
            (1, "trusted-system-podman-create-only") => guard_rule.is_none() && !has_prior_intent,
            (2, GUARDED_CREATE_OPERATION) => has_guard_rule && !has_prior_intent,
            (3, "trusted-system-podman-restore-guard") => {
                has_guard_rule
                    && plan
                        .prior_intent_sha256
                        .is_some_and(|digest| digest != [0; 32])
            }
            _ => false,
        };
        let retained = cfg!(feature = "research-podman-egress")
            && plan.operation == RETAINED_CREATE_OPERATION
            && plan.version == 2
            && has_guard_rule
            && !has_prior_intent
            && shape
                .get("reservation")
                .is_some_and(serde_json::Value::is_object)
            && plan.reservation.is_some();
        require(
            (retained || supported && shape.get("reservation").is_none())
                && (!has_acquisition
                    || (plan.version == 2
                        && plan.acquisition_sha256.is_some_and(|hash| hash != [0; 32])))
                && plan.owner_uid == uid
                && plan.instance == instance
                && identifier(instance)
                && identifier(&plan.deployment)
                && plan.generation != 0
                && plan
                    .expires_uptime
                    .checked_sub(plan.issued_uptime)
                    .is_some_and(|s| (1..=120).contains(&s)),
        )?;
        plan.launcher.validate()?;
        Ok(plan)
    }

    fn current(&self, deadline: Instant) -> Result<(), Error> {
        require(self.boot_id == boot()?)?;
        let uptime = fs::read_to_string("/proc/uptime")?
            .split_once('.')
            .and_then(|(s, _)| s.parse::<u64>().ok())
            .ok_or(Error::Approval)?;
        self.authorized_at(uptime, Instant::now(), deadline)
    }

    fn authorized_at(&self, uptime: u64, now: Instant, deadline: Instant) -> Result<(), Error> {
        require((self.issued_uptime..self.expires_uptime).contains(&uptime) && now < deadline)
    }
}

pub(super) struct Held {
    file: File,
    changed: (i64, i64),
    bytes: Vec<u8>,
    path: String,
}

impl Held {
    pub(super) fn pin(path: String, limit: u64) -> Result<Self, Error> {
        let file = private(&path)?;
        file.try_lock().map_err(|_| Error::Approval)?;
        let meta = file.metadata()?;
        let bytes = read(&file, limit)?;
        let held = Self {
            file,
            bytes,
            path,
            changed: (meta.ctime(), meta.ctime_nsec()),
        };
        held.check()?;
        Ok(held)
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        let visible = private(&self.path)?;
        let meta = visible.metadata()?;
        require(
            meta.gid() == 0
                && meta.mode() & 0o7777 == 0o600
                && identity(&meta) == identity(&self.file.metadata()?)
                && (meta.ctime(), meta.ctime_nsec()) == self.changed
                && read(&visible, self.bytes.len() as u64)? == self.bytes,
        )
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }
}

// Hash both approved copies once. Keep their inodes and reject any later
// change, including replacement with a byte-identical executable.
struct Wrapper {
    path: &'static str,
    held: File,
    changed: (i64, i64),
}

impl Wrapper {
    fn pin(path: &'static str, digest: [u8; 32]) -> Result<Self, Error> {
        let held = open(path, OFlags::PATH)?;
        let meta = held.metadata()?;
        require(executable(path)? == (identity(&meta), digest))?;
        let pin = Self {
            path,
            held,
            changed: (meta.ctime(), meta.ctime_nsec()),
        };
        pin.check()?;
        Ok(pin)
    }

    fn check(&self) -> Result<(), Error> {
        let current = open(self.path, OFlags::PATH)?.metadata()?;
        require(
            current.uid() == 0
                && current.gid() == 0
                && current.nlink() == 1
                && current.mode() & 0o7777 == 0o755
                && current.is_file()
                && identity(&current) == identity(&self.held.metadata()?)
                && self.changed == (current.ctime(), current.ctime_nsec()),
        )
    }
}

pub(super) struct Sources {
    owner: File,
    plan_file: Held,
    inventory: Held,
    acquisition: Option<Acquisition>,
    wrappers: [Wrapper; 2],
    pub(super) config: File,
    config_time: (i64, i64),
    pub(super) network: Option<RetainedNamespace>,
    pub(super) plan: Plan,
    pub(super) profile: PodmanApproval,
    deadline: Instant,
}

impl Sources {
    pub(super) fn pin(
        owner: File,
        uid: u32,
        instance: &str,
        deadline: Instant,
    ) -> Result<Self, Error> {
        let (held, plan) = Plan::pin(format!("{PLANS}/{uid}.json"), uid, instance)?;
        require(matches!(plan.version, 1 | 2))?;
        Self::pin_sources(owner, held, plan, deadline)
    }

    pub(super) fn pin_restore(
        owner: File,
        uid: u32,
        instance: &str,
        deadline: Instant,
    ) -> Result<Self, Error> {
        let (held, plan) = Plan::pin(format!("{PLANS}/{uid}.podman-restore.json"), uid, instance)?;
        require(plan.version == 3)?;
        Self::pin_sources(owner, held, plan, deadline)
    }

    fn pin_sources(
        owner: File,
        plan_file: Held,
        plan: Plan,
        deadline: Instant,
    ) -> Result<Self, Error> {
        let uid = plan.owner_uid;
        let inventory = Held::pin(INVENTORY.into(), 256 * 1024)?;
        plan.current(deadline)?;
        let config = launcher::config(uid)?;
        let meta = config.metadata()?;
        let profile = PodmanApproval::read(std::io::stdin())?;
        let setup = profile.setup();
        require(
            setup.uid == uid
                && setup.instance == plan.instance
                && setup.slice != "palladium00000000000000000000000000000000.slice"
                && profile.fingerprint() == plan.approval_sha256
                && <[u8; 32]>::from(Sha256::digest(&inventory.bytes)) == plan.inventory_sha256,
        )?;
        let acquisition = plan
            .acquisition_sha256
            .map(|hash| Acquisition::pin(uid, &plan.instance, hash, &profile))
            .transpose()?;
        let network = plan
            .reservation
            .as_ref()
            .map(|approved| plan.launcher.retain_network(setup, &config, approved))
            .transpose()?;
        let sources = Self {
            owner,
            plan_file,
            inventory,
            acquisition,
            wrappers: [
                Wrapper::pin(MANAGED, plan.managed_sha256)?,
                Wrapper::pin(WRAPPER, plan.managed_sha256)?,
            ],
            config,
            network,
            plan,
            profile,
            deadline,
            config_time: (meta.ctime(), meta.ctime_nsec()),
        };
        sources.authorize()?;
        Ok(sources)
    }

    pub(super) fn original_plan(&self) -> Result<(Held, Plan), Error> {
        require(self.plan.version == 3)?;
        let uid = self.plan.owner_uid;
        let (held, plan) = Plan::pin(format!("{PLANS}/{uid}.json"), uid, &self.plan.instance)?;
        require(plan.version == 2)?;
        Ok((held, plan))
    }

    pub(super) fn original_image_approval(&self, original: &Plan) -> Result<Held, Error> {
        let uid = self.plan.owner_uid;
        let held = Held::pin(format!("{PLANS}/{uid}.podman-original-approval.json"), 4096)?;
        self.profile
            .check_historical_image(held.bytes(), original.approval_sha256)?;
        Ok(held)
    }

    pub(super) fn inventory(&self) -> &[u8] {
        &self.inventory.bytes
    }
    pub(super) fn plan_digest(&self) -> [u8; 32] {
        self.plan_file.digest()
    }

    pub(super) fn acquired_repository(&self) -> Result<&ImageRepository, Error> {
        let acquisition = self.acquisition.as_ref().ok_or(Error::ImageProvenance)?;
        Barrier::acquisition(self.profile.setup().uid)?;
        acquisition.check()?;
        Ok(&acquisition.repository)
    }

    pub(super) fn require_bound_acquisition(&self) -> Result<(), Error> {
        let uid = self.profile.setup().uid;
        let destination = Barrier::acquisition(uid)?;
        if self.acquisition.is_none() {
            destination.fresh()?;
            Acquisition::require_origin_absent(uid)?;
        }
        Ok(())
    }

    pub(super) fn check(&self) -> Result<(), Error> {
        let setup = self.profile.setup();
        let uid = setup.uid;
        roots()?;
        require(crate::linux::peer::trusted(crate::linux::ROOT)?.is_dir())?;
        incarnation::check_reserved(uid, &self.owner)?;
        self.plan_file.check()?;
        self.inventory.check()?;
        self.profile.check()?;
        if let Some(acquisition) = &self.acquisition {
            acquisition.check()?;
        }
        for wrapper in &self.wrappers {
            wrapper.check()?;
        }
        let visible = launcher::config(uid)?.metadata()?;
        require(
            identity(&visible) == identity(&self.config.metadata()?)
                && self.config_time == (visible.ctime(), visible.ctime_nsec()),
        )?;
        self.plan.launcher.custody(setup, &self.config)?;
        if let Some((approved, network)) = self.plan.reservation.as_ref().zip(self.network.as_ref())
        {
            self.plan.launcher.check_network(approved, network)?;
        }
        launcher::verify(setup)?;
        self.current()
    }

    pub(super) fn current(&self) -> Result<(), Error> {
        self.plan.current(self.deadline)
    }

    pub(super) fn authorize(&self) -> Result<(), Error> {
        let setup = self.profile.setup();
        self.plan.launcher.service(setup.pid)?;
        require_manual_wrapper()?;
        let home = open(&setup.home, OFlags::PATH | OFlags::DIRECTORY)?.metadata()?;
        require(
            home.uid() == setup.uid
                && home.mode() & 0o022 == 0
                && account(setup.uid, &setup.home, &fs::read_to_string("/etc/passwd")?)?
                    == setup.gid,
        )?;
        self.check()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palladium_firewall::rules::Mode;
    use serde_json::json;

    fn launch_approval() -> serde_json::Value {
        let digest = vec![42u8; 32];
        json!({
           "version":1,"operation":"trusted-system-podman-create-only","owner_uid":1141,
           "instance":"owner","deployment":"reservation-proof","generation":1,
           "boot_id":"previous","issued_uptime":100,"expires_uptime":220,
           "launcher":{"unit":"pd137api1111111111111111.service","invocation":"a".repeat(32),
                       "parent_pid":56,"listener_pidfd":3,"group_fd":4,"socket_fd":5,"config_fd":6},
           "approval_sha256":digest,"inventory_sha256":digest,"managed_sha256":digest
        })
    }

    #[test]
    fn exact_single_boot_launch_approval() {
        let value = launch_approval();
        let parse = |s: &str| Plan::parse(s.as_bytes(), 1141, "owner");
        let text = value.to_string();
        let plan = parse(&text).unwrap();
        let now = Instant::now();
        let deadline = now + std::time::Duration::from_secs(1);
        assert!(plan.current(deadline).is_err());
        plan.authorized_at(219, now, deadline).unwrap();
        // Either clock can expire during the final synchronous readback.
        assert!(plan.authorized_at(220, now, deadline).is_err());
        assert!(plan.authorized_at(219, deadline, deadline).is_err());
        assert!(plan.authorized_at(99, now, deadline).is_err());
        assert!(parse(&text.replacen('{', r#"{"version":1,"#, 1)).is_err());
        for (path, replacement) in [
            ("/version", json!(2)),
            ("/operation", json!("approve")),
            ("/owner_uid", json!(1142)),
            ("/generation", json!(0)),
            ("/instance", json!("other")),
            ("/deployment", json!("")),
            ("/expires_uptime", json!(221)),
            ("/expires_uptime", json!(99)),
            ("/launcher", json!([])),
            ("/launcher/unit", json!("podman.service")),
            ("/launcher/invocation", json!("")),
            ("/launcher/parent_pid", json!(1)),
            ("/managed_sha256", json!([1, 2])),
        ] {
            let mut denied = value.clone();
            *denied.pointer_mut(path).unwrap() = replacement;
            assert!(parse(&denied.to_string()).is_err(), "{path}");
        }
        let mut extra = value;
        extra["body"] = json!({});
        assert!(parse(&extra.to_string()).is_err());
    }

    #[test]
    fn guard_rule_requires_the_versioned_operation_and_object() {
        let parse =
            |value: &serde_json::Value| Plan::parse(value.to_string().as_bytes(), 1141, "owner");
        let rule = json!({"mode":"block"});
        let mut approval = launch_approval();
        assert!(parse(&approval).unwrap().guard_rule.is_none());
        let mut wrong_profile = approval.clone();
        wrong_profile["version"] = json!(2);
        wrong_profile["guard_rule"] = rule.clone();
        wrong_profile["operation"] = if GUARDED_CREATE_OPERATION.ends_with("-egress") {
            json!("trusted-system-podman-create-and-guard")
        } else {
            json!("trusted-system-podman-create-and-guard-egress")
        };
        assert!(parse(&wrong_profile).is_err());
        for value in [rule.clone(), serde_json::Value::Null] {
            approval["guard_rule"] = value;
            assert!(parse(&approval).is_err());
        }

        approval["guard_rule"] = rule.clone();
        approval["operation"] = json!(GUARDED_CREATE_OPERATION);
        assert!(parse(&approval).is_err());
        approval["version"] = json!(2);
        assert_eq!(
            parse(&approval).unwrap().guard_rule,
            Some(Rule {
                mode: Mode::Block,
                sites: Vec::new()
            })
        );
        for value in [json!(null), json!(["block", []]), json!({"mode":"other"})] {
            approval["guard_rule"] = value;
            assert!(parse(&approval).is_err());
        }
        approval.as_object_mut().unwrap().remove("guard_rule");
        assert!(parse(&approval).is_err());
        approval["operation"] = json!("trusted-system-podman-create-only");
        approval["guard_rule"] = rule;
        assert!(parse(&approval).is_err());
    }

    #[test]
    fn retained_create_requires_its_own_operation_and_typed_descriptor() {
        let parse =
            |value: &serde_json::Value| Plan::parse(value.to_string().as_bytes(), 1141, "owner");
        let reservation = json!({"fd":7,"identity":[4,93],"placeholder":[19,410]});
        let mut value = launch_approval();
        value["reservation"] = reservation.clone();
        assert!(parse(&value).is_err());
        value["version"] = json!(2);
        value["operation"] = json!(GUARDED_CREATE_OPERATION);
        value["guard_rule"] = json!({"mode":"limit","sites":["10.211.0.2","fdab::2"]});
        assert!(parse(&value).is_err());
        value["operation"] = json!(RETAINED_CREATE_OPERATION);
        assert_eq!(
            parse(&value).is_ok(),
            cfg!(feature = "research-podman-egress")
        );
        for invalid in [
            json!(null),
            json!({"fd":7}),
            json!([7, [4, 93], [19, 410]]),
            json!({"fd":7,"identity":[4,93],"placeholder":[19,410],"path":"/tmp/net"}),
        ] {
            value["reservation"] = invalid;
            assert!(parse(&value).is_err());
        }
    }

    #[test]
    fn acquisition_digest_requires_an_inhibited_guarded_create() {
        let parse =
            |value: &serde_json::Value| Plan::parse(value.to_string().as_bytes(), 1141, "owner");
        let mut approval = launch_approval();
        approval["acquisition_sha256"] = json!(vec![42u8; 32]);
        assert!(parse(&approval).is_err());
        approval["version"] = json!(2);
        approval["operation"] = json!(GUARDED_CREATE_OPERATION);
        approval["guard_rule"] = json!({"mode":"block"});
        assert_eq!(
            parse(&approval).unwrap().acquisition_sha256,
            Some([42u8; 32])
        );
        for digest in [json!(null), json!(vec![0u8; 32]), json!([1])] {
            let mut invalid = approval.clone();
            invalid["acquisition_sha256"] = digest;
            assert!(parse(&invalid).is_err());
        }
        approval["version"] = json!(3);
        approval["operation"] = json!("trusted-system-podman-restore-guard");
        approval["prior_intent_sha256"] = json!(vec![1u8; 32]);
        assert!(parse(&approval).is_err());
    }

    #[test]
    fn restore_requires_a_guard_rule_and_prior_intent_binding() {
        let parse =
            |value: &serde_json::Value| Plan::parse(value.to_string().as_bytes(), 1141, "owner");
        let prior = [42u8; 32];
        let mut approval = launch_approval();
        for candidate in [json!(null), json!(prior)] {
            approval["prior_intent_sha256"] = candidate;
            assert!(parse(&approval).is_err());
        }
        approval["version"] = json!(2);
        approval["operation"] = json!(GUARDED_CREATE_OPERATION);
        approval["guard_rule"] = json!({"mode":"block"});
        for candidate in [json!(null), json!(prior)] {
            approval["prior_intent_sha256"] = candidate;
            assert!(parse(&approval).is_err());
        }

        approval["version"] = json!(3);
        assert!(parse(&approval).is_err());
        approval["operation"] = json!("trusted-system-podman-restore-guard");
        let plan = parse(&approval).unwrap();
        assert_eq!(plan.prior_intent_sha256, Some(prior));
        assert_eq!(plan.guard_rule.unwrap().mode, Mode::Block);
        for candidate in [json!(null), json!(vec![0u8; 32]), json!([1u8])] {
            approval["prior_intent_sha256"] = candidate;
            assert!(parse(&approval).is_err());
        }
        approval
            .as_object_mut()
            .unwrap()
            .remove("prior_intent_sha256");
        assert!(parse(&approval).is_err());
        approval["prior_intent_sha256"] = json!(prior);
        for candidate in [json!(null), json!(["block", []])] {
            approval["guard_rule"] = candidate;
            assert!(parse(&approval).is_err());
        }
        approval.as_object_mut().unwrap().remove("guard_rule");
        assert!(parse(&approval).is_err());
    }
}
