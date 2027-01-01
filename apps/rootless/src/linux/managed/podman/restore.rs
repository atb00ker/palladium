//! Restore or verify protection for an already recorded stopped workload after a reboot.
use std::io;

use palladium_firewall::contract::v2::{Target, WorkloadKind};
use palladium_firewall_guard::{Binding, Engine, Guard};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::linux::Error;
use crate::linux::managed::barrier::Barrier;
use crate::linux::managed::podman::request::{Payload, ROUTE};
use crate::linux::managed::podman::sources::{Plan, Sources};
use crate::linux::managed::podman::{Checkpoint, guard_nonce, verify_binding};
use crate::linux::managed::{require, restore::valid_boot};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PriorIntent {
    version: u8,
    kind: String,
    inhibited: bool,
    boot_id: String,
    owner_uid: u32,
    instance: String,
    generation: u64,
    plan_sha256: [u8; 32],
    parent: [u64; 2],
    method: String,
    route: String,
    body_sha256: [u8; 32],
}

impl PriorIntent {
    fn verify(
        &self,
        current: &Plan,
        original: &Plan,
        original_digest: [u8; 32],
        payload: &Payload,
        owner_uid: u32,
        instance: &str,
    ) -> Result<(), Error> {
        require(
            self.version == 2
                && self.kind == "podman-create-intent"
                && self.inhibited
                && valid_boot(&self.boot_id)
                && self.boot_id == original.boot_id
                && self.boot_id != current.boot_id
                && self.owner_uid == owner_uid
                && self.instance == instance
                && self.generation == original.generation
                && self.plan_sha256 == original_digest
                && self.method == "POST"
                && self.route == ROUTE
                && self.body_sha256 == payload.digest()
                && current.generation == original.generation
                && current.deployment == original.deployment
                && current.guard_rule == original.guard_rule,
        )
    }
}

fn record<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, Error> {
    require(bytes.first() == Some(&b'{') && bytes.len() <= 4096)?;
    serde_json::from_slice(bytes).map_err(|_| Error::Approval)
}

pub(super) enum Operation {
    Restore,
    CheckBinding { image_continuity: bool },
}

pub(super) async fn run(
    sources: &Sources,
    barrier: &Barrier,
    operation: Operation,
) -> Result<(), Error> {
    let profile = &sources.profile;
    let setup = profile.setup();
    let plan = &sources.plan;
    let rule = plan.guard_rule.as_ref().ok_or(Error::Approval)?;
    Guard::validate_rule(rule)?;
    let nonce = guard_nonce(&setup.slice)?;
    let label = &setup.slice["palladium".len()..setup.slice.len() - ".slice".len()];
    let (original_file, original) = sources.original_plan()?;
    let (intent_file, intent_bytes) = barrier.previous()?;
    let intent: PriorIntent = record(&intent_bytes)?;
    let intent_digest: [u8; 32] = Sha256::digest(&intent_bytes).into();
    require(plan.prior_intent_sha256 == Some(intent_digest))?;
    intent.verify(
        plan,
        &original,
        original_file.digest(),
        &Payload::new(setup, label, None)?,
        setup.uid,
        &setup.instance,
    )?;
    let original_approval = if matches!(
        operation,
        Operation::CheckBinding {
            image_continuity: true
        }
    ) {
        Some(sources.original_image_approval(&original)?)
    } else {
        None
    };
    let checkpoint = barrier.checkpoint()?;
    let (checkpoint_file, checkpoint_bytes) = checkpoint.previous()?;
    let stopped: Checkpoint = record(&checkpoint_bytes)?;
    stopped.matches(&intent_bytes, &setup.instance, &plan.deployment)?;
    let receipt = barrier.receipt()?;
    let (receipt_file, receipt_bytes) = receipt.previous()?;
    require(receipt_bytes == stopped.guarded_receipt()?.into_bytes())?;
    let verify_prior = || {
        original_file.check()?;
        if let Some(approval) = &original_approval {
            approval.check()?;
        }
        barrier.verify(&intent_file, &intent_bytes)?;
        checkpoint.verify(&checkpoint_file, &checkpoint_bytes)?;
        receipt.verify(&receipt_file, &receipt_bytes)
    };
    let attempt = barrier.restore_attempt(&plan.boot_id)?;
    let result = barrier.restore_receipt(&plan.boot_id)?;
    let bytes = json!({
        "version":1,"kind":"podman-restore-attempt","inhibited":true,"boot_id":plan.boot_id,
        "owner_uid":setup.uid,"instance":setup.instance,"generation":plan.generation,
        "plan_sha256":sources.plan_digest(),"intent_sha256":intent_digest,
        "previous_receipt_sha256":<[u8;32]>::from(Sha256::digest(&receipt_bytes)),
        "previous_parent":intent.parent,"parent":setup.parent,"container_id":stopped.container_id,
    })
    .to_string();
    let data = json!({
        "version":1,"kind":"podman-restore-receipt","inhibited":true,
        "attempt_sha256":<[u8;32]>::from(Sha256::digest(bytes.as_bytes())),
        "container_id":stopped.container_id,"created":stopped.created,"target":stopped.target,
        "guard_installed":true,
    })
    .to_string();

    let observed_restore = match operation {
        Operation::Restore => {
            attempt.fresh()?;
            result.fresh()?;
            None
        }
        Operation::CheckBinding { .. } => {
            let (attempt_file, attempt_bytes) = attempt.previous()?;
            require(attempt_bytes == bytes.as_bytes())?;
            let (receipt_file, receipt_bytes) = result.previous()?;
            require(receipt_bytes == data.as_bytes())?;
            Some((
                attempt_file,
                receipt_file,
                verify_binding::proposal(sources, &stopped)?,
            ))
        }
    };
    let verify_observation = || {
        verify_prior()?;
        if let Some((attempt_file, receipt_file, proposal)) = &observed_restore {
            attempt.verify(attempt_file, bytes.as_bytes())?;
            result.verify(receipt_file, data.as_bytes())?;
            proposal.check()?;
        }
        Ok(())
    };
    let source = || {
        sources
            .check()
            .and_then(|()| verify_observation())
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    };
    let instance = profile.unbound(sources.inventory())?;
    let observed = profile
        .observe_stopped(&instance, &source, &stopped.defaults_sha256)
        .await?;
    let guard = Guard::new(
        Binding {
            engine: Engine::Podman,
            owner_uid: setup.uid,
            target: Target {
                kind: WorkloadKind::Container,
                id: stopped.target.clone(),
            },
            container_id: stopped.container_id.clone(),
            nonce,
            generation: plan.generation,
        },
        rule,
    )?;
    let check = || {
        sources.authorize()?;
        observed.configuration(&sources.config)?;
        observed.check()?;
        verify_observation()?;
        sources.current()
    };
    if observed_restore.is_some() {
        let admission = guard.admit_pinned(observed.parent())?;
        stopped.verify_stopped(&observed, label, None).await?;
        check()?;
        guard.recheck_pinned_admission(&admission, observed.parent())?;
        observed.check()?;
        if let Some(approval) = &original_approval {
            approval.check()?;
        }
        return sources.current();
    }

    stopped.verify_stopped(&observed, label, None).await?;
    let claimed = attempt.persist_checked(bytes.as_bytes(), || {
        result.fresh()?;
        check()
    })?;
    let verify = || {
        attempt.verify(&claimed, bytes.as_bytes())?;
        check()
    };
    verify()?;
    guard.install_pinned(observed.parent())?;
    stopped.verify_stopped(&observed, label, None).await?;
    let admission = guard.admit_pinned(observed.parent())?;
    let published = result.persist_guarded(
        data.as_bytes(),
        verify,
        || Ok(guard.recheck_pinned_admission(&admission, observed.parent())?),
        || sources.current(),
    )?;
    result.verify(&published, data.as_bytes())?;
    verify()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_requires_a_different_boot_and_the_same_original_address_rule() {
        let old_boot = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let new_boot = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let mut plan = json!({
            "version": 2, "operation": crate::linux::managed::podman::GUARDED_CREATE_OPERATION,
            "owner_uid": 1141, "instance": "owner", "deployment": "pinned", "generation": 1,
            "boot_id": old_boot, "issued_uptime": 100, "expires_uptime": 200,
            "launcher": {
                "unit": "pd137api1111111111111111.service", "invocation": "a".repeat(32),
                "parent_pid": 56, "listener_pidfd": 3, "group_fd": 4, "socket_fd": 5, "config_fd": 6
            },
            "approval_sha256": vec![1; 32], "inventory_sha256": vec![1; 32],
            "managed_sha256": vec![1; 32], "guard_rule": {"mode":"block","sites":[]}
        });
        let parse = |value: &serde_json::Value| {
            Plan::parse(&serde_json::to_vec(value).unwrap(), 1141, "owner").unwrap()
        };
        let original = parse(&plan);
        plan["version"] = json!(3);
        plan["operation"] = json!("trusted-system-podman-restore-guard");
        plan["prior_intent_sha256"] = json!(vec![2; 32]);
        let setup = serde_json::from_value(json!({
            "uid":1141,"gid":1141,"pid":24,"socket":[4,5,6,7],"parent":[8,9],
            "instance":"owner","image_id":"c".repeat(64),"home":"/home/owner",
            "slice":"palladium11111111111111111111111111111111.slice"
        }))
        .unwrap();
        let payload = Payload::new(&setup, &"1".repeat(32), None).unwrap();
        let prior = PriorIntent {
            version: 2,
            kind: "podman-create-intent".into(),
            inhibited: true,
            boot_id: old_boot.into(),
            owner_uid: 1141,
            instance: "owner".into(),
            generation: 1,
            plan_sha256: [3; 32],
            parent: [1, 2],
            method: "POST".into(),
            route: ROUTE.into(),
            body_sha256: payload.digest(),
        };
        let verify = |plan: &serde_json::Value| {
            prior.verify(&parse(plan), &original, [3; 32], &payload, 1141, "owner")
        };
        assert!(verify(&plan).is_err());
        plan["boot_id"] = json!(new_boot);
        assert!(verify(&plan).is_ok());
        plan["guard_rule"]["mode"] = json!("allow");
        assert!(verify(&plan).is_err());
    }
}
