//! Check a proposed inventory binding without publishing it or authorizing a start.
use std::io;

use palladium_firewall::contract::v2::{Target, WorkloadKind};
use palladium_firewall_guard::verify_confirmed_image_rule;
use palladium_firewall_inventory::{
    PODMAN_EGRESS_FIXTURE, Scope, StoppedBinding, binding_matches,
    config::{Binding as InventoryBinding, Config, Runtime},
};
use sha2::{Digest, Sha256};

use crate::linux::managed::podman::{
    Checkpoint, Payload, Sources, guard_nonce, intent, probe, request::NAME, sources::Held, start,
    status,
};
use crate::linux::managed::{PLANS, barrier::Barrier, require};
use crate::linux::{Error, store};

fn proposed_binding(
    mut baseline: Config,
    proposed: &Config,
    uid: u32,
    record: &Checkpoint,
) -> Result<(), Error> {
    let instance = baseline
        .instances
        .iter_mut()
        .find(|instance| {
            instance.id == record.instance
                && instance.owner_uid == uid
                && instance.runtime == Runtime::Podman
        })
        .ok_or(Error::Approval)?;
    require(instance.bindings.is_empty())?;
    instance.bindings.push(InventoryBinding {
        deployment: record.deployment.clone(),
        container_id: record.container_id.clone(),
        compose: None,
    });
    let binding = StoppedBinding {
        scope: Scope::Rootless(Runtime::Podman, uid),
        instance: &record.instance,
        target: &record.target,
        container: &record.container_id,
    };
    binding_matches(&binding, instance)?;
    require(
        baseline.instances.len() == proposed.instances.len()
            && baseline
                .instances
                .iter()
                .zip(&proposed.instances)
                .all(|(expected, supplied)| expected.same_configuration(supplied)),
    )
}

pub(super) fn proposal(sources: &Sources, record: &Checkpoint) -> Result<Held, Error> {
    let uid = sources.profile.setup().uid;
    let proposed = Held::pin(format!("{PLANS}/{}.podman-binding.json", uid), 256 * 1024)?;
    proposed_binding(
        Config::parse(sources.inventory())?,
        &Config::parse(proposed.bytes())?,
        uid,
        record,
    )?;
    Ok(proposed)
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Binding,
    FirstStart,
    Callback,
    Start,
    Status { transport: bool },
    AbortPending,
}

pub(super) async fn run(sources: &Sources, barrier: &Barrier, mode: Mode) -> Result<(), Error> {
    let first_start = !matches!(mode, Mode::Binding);
    let profile = &sources.profile;
    let setup = profile.setup();
    let plan = &sources.plan;
    let rule = plan.guard_rule.as_ref().ok_or(Error::Approval)?;
    let check_rule = || {
        if first_start {
            verify_confirmed_image_rule(sources.acquired_repository()?, rule)?;
        }
        Ok::<(), Error>(())
    };
    check_rule()?;
    let nonce = guard_nonce(&setup.slice)?;
    let label = &setup.slice["palladium".len()..setup.slice.len() - ".slice".len()];
    let network = sources.network.as_ref();
    let reservation = network.map(super::RetainedNamespace::view).transpose()?;
    let payload = Payload::new(setup, label, reservation.map(|(path, _)| path))?;

    let (intent_file, intent_bytes) = barrier.previous()?;
    require(intent_bytes == intent(sources, &payload, 2).as_bytes())?;
    let checkpoint = barrier.checkpoint()?;
    let (checkpoint_file, checkpoint_bytes) = checkpoint.previous()?;
    require(checkpoint_bytes.first() == Some(&b'{') && checkpoint_bytes.len() <= 4096)?;
    let record: Checkpoint =
        serde_json::from_slice(&checkpoint_bytes).map_err(|_| Error::Approval)?;
    record.matches(&intent_bytes, &setup.instance, &plan.deployment)?;
    let receipt = barrier.receipt()?;
    let (receipt_file, receipt_bytes) = receipt.previous()?;
    require(receipt_bytes == record.guarded_receipt()?.as_bytes())?;

    let proposed = proposal(sources, &record)?;

    let verify_records = || {
        barrier.verify(&intent_file, &intent_bytes)?;
        checkpoint.verify(&checkpoint_file, &checkpoint_bytes)?;
        receipt.verify(&receipt_file, &receipt_bytes)?;
        proposed.check()
    };
    let source = || {
        sources
            .check()
            .and_then(|()| verify_records())
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    };
    let instance = profile.unbound(sources.inventory())?;
    let status_operation = match mode {
        Mode::Status { transport } => Some(status::Operation::Inspect { transport }),
        Mode::AbortPending => Some(status::Operation::AbortPending),
        _ => None,
    };
    let observed = if status_operation.is_some() {
        profile
            .observe_fixture_attempt(&instance, &source, &record.defaults_sha256)
            .await?
    } else {
        profile
            .observe_stopped(&instance, &source, &record.defaults_sha256)
            .await?
    };
    let workload = store::Plan {
        engine: crate::linux::Engine::Podman,
        owner_uid: setup.uid,
        home: setup.home.clone(),
        target: Target {
            kind: WorkloadKind::Container,
            id: record.target.clone(),
        },
        container_id: record.container_id.clone(),
        nonce,
        generation: plan.generation,
        rule: rule.clone(),
        image_policy: None,
    };
    let guard = workload.guard()?;
    let verify_sources = || {
        sources.authorize()?;
        observed.configuration(&sources.config)?;
        check_rule()?;
        observed.check_custody()?;
        if let Some((path, identity)) = reservation {
            observed.reserved_network(std::path::Path::new(path), identity)?;
        }
        verify_records()?;
        sources.current()
    };
    let evidence = |domain: &[u8]| {
        Sha256::new()
            .chain_update(domain)
            .chain_update(sources.plan_digest())
            .chain_update(Sha256::digest(&intent_bytes))
            .chain_update(Sha256::digest(&checkpoint_bytes))
            .chain_update(Sha256::digest(&receipt_bytes))
            .chain_update(proposed.digest())
            .finalize()
            .into()
    };
    let domain: &[u8] = if reservation.is_some() {
        b"palladium.podman.guarded-retained-egress.v1"
    } else if PODMAN_EGRESS_FIXTURE {
        b"palladium.podman.guarded-egress.v1"
    } else {
        b"palladium.podman.guarded-start.v1"
    };
    if let Some(operation) = status_operation {
        let check_transport = |approval| {
            let network = network.ok_or(Error::Approval)?;
            super::transport::Transport::pin(
                approval,
                plan.launcher.supervisor(),
                setup,
                network,
                &observed,
            )
            .map(drop)
        };
        return status::Observation {
            plan: &workload,
            observed: &observed,
            barrier,
            guard: &guard,
            evidence: evidence(domain),
            created: &record.created,
            manifest: profile.image_identity().1,
            reservation,
        }
        .run(
            operation,
            verify_sources,
            || sources.current(),
            check_transport,
        )
        .await;
    }
    let admission = guard.admit_pinned(observed.parent())?;
    if first_start {
        let manifest = profile.image_identity().1;
        let (target, created) = if let Some(reservation) = reservation {
            observed
                .verify_reserved_stopped(
                    &record.container_id,
                    &record.deployment,
                    NAME,
                    label,
                    reservation,
                    Some(manifest),
                )
                .await?
        } else {
            observed
                .verify_stopped_origin(
                    &record.container_id,
                    &record.deployment,
                    NAME,
                    label,
                    manifest,
                )
                .await?
        };
        require(target == record.target && created == record.created)?;
    } else {
        record.verify_stopped(&observed, label, None).await?;
    }
    let verify = || {
        verify_sources()?;
        guard.recheck_pinned_admission(&admission, observed.parent())?;
        observed.check()?;
        sources.current()
    };
    verify()?;
    if matches!(mode, Mode::Callback | Mode::Start) {
        let stream = observed.connect_fixture_start().await?;
        if matches!(mode, Mode::Start) {
            let trial = start::Trial {
                setup,
                plan: workload,
                guard: &guard,
                admission: &admission,
                observed: &observed,
                barrier,
                evidence: evidence(domain),
                network,
                supervisor: plan.launcher.supervisor(),
            };
            trial
                .run(stream, verify_sources, || sources.current())
                .await?;
            observed
                .verify_fixture_exit(
                    &record.container_id,
                    &record.created,
                    profile.image_identity().1,
                    reservation,
                )
                .await?;
            verify()?;
        } else {
            probe::run(
                setup,
                &observed,
                &record.container_id,
                evidence(b"palladium.podman.callback-probe.v1"),
                barrier,
                stream,
                verify,
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_the_recorded_binding_may_be_added_to_the_inventory() {
        let baseline = json!({
            "version": 1,
            "instances": [
                {"id": "owner", "owner_uid": 1141, "runtime": "podman", "socket": "/run/user/1141/podman.sock"},
                {"id": "other", "owner_uid": 1142, "runtime": "podman", "socket": "/run/user/1142/podman.sock"}
            ]
        });
        let parse =
            |value: &serde_json::Value| Config::parse(&serde_json::to_vec(value).unwrap()).unwrap();
        let container_id = "a".repeat(64);
        let mut proposed = baseline.clone();
        proposed["instances"][0]["bindings"] =
            json!([{"deployment": "browser", "container_id": container_id}]);
        let config = parse(&proposed);
        let instance = &config.instances[0];
        let mut record = Checkpoint {
            version: 2,
            kind: "podman-stopped-checkpoint".into(),
            inhibited: true,
            intent_sha256: [1; 32],
            response_sha256: [2; 32],
            container_id,
            created: "recorded".into(),
            instance: "owner".into(),
            deployment: "browser".into(),
            target: instance
                .target_id(instance.bindings[0].target_key())
                .unwrap(),
            defaults_sha256: "b".repeat(64),
        };
        let check = |candidate: &Config, uid, stopped: &Checkpoint| {
            proposed_binding(parse(&baseline), candidate, uid, stopped)
        };
        assert!(check(&config, 1141, &record).is_ok());
        assert!(check(&config, 1142, &record).is_err());
        assert!(check(&parse(&baseline), 1141, &record).is_err());

        for (index, path) in [
            (0, "/run/user/1141//podman.sock"),
            (1, "/run/user/1142/./podman.sock"),
        ] {
            let mut altered = proposed.clone();
            altered["instances"][index]["socket"] = json!(path);
            assert!(check(&parse(&altered), 1141, &record).is_err());
        }

        let mut altered = proposed.clone();
        altered["instances"][1]["socket"] = json!("/run/user/1142/replacement.sock");
        assert!(check(&parse(&altered), 1141, &record).is_err());
        altered = proposed.clone();
        altered["instances"][0]["bindings"][0]["container_id"] = json!("c".repeat(64));
        assert!(check(&parse(&altered), 1141, &record).is_err());
        altered = proposed.clone();
        altered["instances"][0]["bindings"][0]["compose"] =
            json!({"project": "demo", "service": "browser", "replica": 1});
        assert!(check(&parse(&altered), 1141, &record).is_err());

        record.target = "d".repeat(64);
        assert!(check(&config, 1141, &record).is_err());
    }
}
