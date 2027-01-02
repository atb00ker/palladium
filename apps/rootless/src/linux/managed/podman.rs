//! Debug-only stopped container creation and optional empty guard attachment.
//! A published intent is terminal even if no valid receipt ever arrives.
mod acquisition;
mod launcher;
mod probe;
mod request;
mod restore;
mod sources;
mod start;
mod status;
mod transport;
mod verify_binding;

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use palladium_firewall::contract::v2::{Target, WorkloadKind};
use palladium_firewall::rules::Mode;
use palladium_firewall_guard::{Binding, Engine, Guard};
use palladium_firewall_inventory::{PODMAN_EGRESS_FIXTURE, PodmanObservation};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::linux::managed::barrier::{Attempt, Barrier};
use crate::linux::managed::podman::launcher::RetainedNamespace;
use crate::linux::managed::podman::request::{NAME, Payload, ROUTE};
use crate::linux::managed::podman::sources::Sources;
use crate::linux::managed::{require, require_manual_wrapper, roots};
use crate::linux::{Error, broker, full_id, incarnation};

pub(in crate::linux) use crate::linux::managed::podman::probe::probe_path;
pub(in crate::linux) use crate::linux::managed::podman::start::{ManagedStart, start_path};

const GUARDED_CREATE_OPERATION: &str = if PODMAN_EGRESS_FIXTURE {
    "trusted-system-podman-create-and-guard-egress"
} else {
    "trusted-system-podman-create-and-guard"
};

const RETAINED_CREATE_OPERATION: &str = "trusted-system-podman-create-and-guard-retained-egress";

const LIMIT: Duration = Duration::from_secs(75);

fn guard_nonce(slice: &str) -> Result<[u8; 16], Error> {
    let token = slice
        .strip_prefix("palladium")
        .and_then(|name| name.strip_suffix(".slice"))
        .ok_or(Error::Approval)?;
    let mut nonce = [0; 16];
    for (index, byte) in nonce.iter_mut().enumerate() {
        let hex = token.get(index * 2..index * 2 + 2).ok_or(Error::Approval)?;
        *byte = u8::from_str_radix(hex, 16).map_err(|_| Error::Approval)?;
    }
    require(Guard::slice(nonce) == slice && nonce != [0; 16])?;
    Ok(nonce)
}

pub(in crate::linux) enum Action {
    VerifyAcquisition(String),
    Create,
    Recover,
    Restore,
    CheckBinding { first_start: bool },
    ProbeCallback,
    StartOnce,
    CheckStartStatus { transport: bool },
    AbortPendingStart,
    CheckRestoredBinding { image_continuity: bool },
}

impl Action {
    pub(in crate::linux) fn run(self, uid: u32, instance: &str) -> Result<(), Error> {
        // Cargo also enables dependency features through other workspace members.
        require(PODMAN_EGRESS_FIXTURE == cfg!(feature = "research-podman-egress"))?;
        require(
            !PODMAN_EGRESS_FIXTURE
                || !matches!(self, Self::Restore | Self::CheckRestoredBinding { .. }),
        )?;
        broker::host_root(uid)?;
        roots()?;
        require_manual_wrapper()?;
        let owner = if matches!(
            self,
            Self::CheckBinding { .. }
                | Self::CheckRestoredBinding { .. }
                | Self::ProbeCallback
                | Self::StartOnce
                | Self::CheckStartStatus { .. }
                | Self::AbortPendingStart
        ) {
            incarnation::hold_owner(uid)?
        } else {
            incarnation::reserve_owner(uid)?
        };
        Attempt::fresh(uid)?;
        let barrier = Barrier::open(uid)?;
        if matches!(self, Self::ProbeCallback | Self::StartOnce) {
            barrier.callback_probe()?.fresh()?;
            barrier.guarded_start()?.fresh()?;
            barrier.start_permit()?.fresh()?;
        }
        if matches!(self, Self::Create | Self::VerifyAcquisition(_)) {
            barrier.fresh()?;
        }
        if matches!(self, Self::Create | Self::Recover) {
            barrier.receipt()?.fresh()?;
        }
        if matches!(self, Self::AbortPendingStart) {
            barrier.pending_start_abort()?.fresh()?;
        }
        let deadline = Instant::now() + LIMIT;
        let sources = if matches!(self, Self::Restore | Self::CheckRestoredBinding { .. }) {
            Sources::pin_restore(owner, uid, instance, deadline)?
        } else {
            Sources::pin(owner, uid, instance, deadline)?
        };
        // Retained launch uses its own supervised approval and same-boot recovery.
        require(
            sources.network.is_none()
                || matches!(
                    self,
                    Self::VerifyAcquisition(_)
                        | Self::Create
                        | Self::Recover
                        | Self::StartOnce
                        | Self::CheckStartStatus { .. }
                        | Self::AbortPendingStart
                ),
        )?;
        if PODMAN_EGRESS_FIXTURE {
            require(sources.plan.is_guarded_create())?;
            if !matches!(self, Self::VerifyAcquisition(_)) {
                sources.acquired_repository()?;
                require(sources.plan.guard_rule.as_ref().is_some_and(|rule| {
                    rule.mode == Mode::Limit && rule.sites == ["10.211.0.2", "fdab::2"]
                }))?;
            }
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            tokio::time::timeout_at(deadline.into(), async {
                match self {
                    Self::VerifyAcquisition(repository) => {
                        acquisition::verify(&sources, &barrier, repository).await
                    }
                    Self::Create => create(&sources, &barrier).await,
                    Self::Recover => recover(&sources, &barrier).await,
                    Self::Restore => {
                        restore::run(&sources, &barrier, restore::Operation::Restore).await
                    }
                    Self::CheckRestoredBinding { image_continuity } => {
                        restore::run(
                            &sources,
                            &barrier,
                            restore::Operation::CheckBinding { image_continuity },
                        )
                        .await
                    }
                    Self::CheckBinding { first_start } => {
                        let mode = if first_start {
                            verify_binding::Mode::FirstStart
                        } else {
                            verify_binding::Mode::Binding
                        };
                        verify_binding::run(&sources, &barrier, mode).await
                    }
                    Self::ProbeCallback => {
                        verify_binding::run(&sources, &barrier, verify_binding::Mode::Callback)
                            .await
                    }
                    Self::StartOnce => {
                        verify_binding::run(&sources, &barrier, verify_binding::Mode::Start).await
                    }
                    Self::CheckStartStatus { transport } => {
                        verify_binding::run(
                            &sources,
                            &barrier,
                            verify_binding::Mode::Status { transport },
                        )
                        .await
                    }
                    Self::AbortPendingStart => {
                        verify_binding::run(&sources, &barrier, verify_binding::Mode::AbortPending)
                            .await
                    }
                }
            })
            .await
            .map_err(|_| Error::Closed)?
        })
    }
}

fn intent(sources: &Sources, payload: &Payload, version: u8) -> String {
    let setup = sources.profile.setup();
    let plan = &sources.plan;
    json!({
        "version":version,"kind":"podman-create-intent","inhibited":true,"boot_id":plan.boot_id,
        "owner_uid":setup.uid,"instance":setup.instance,"generation":plan.generation,
        "plan_sha256":sources.plan_digest(),"parent":setup.parent,"method":"POST",
        "route":ROUTE,"body_sha256":payload.digest(),
    })
    .to_string()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    version: u8,
    kind: String,
    inhibited: bool,
    intent_sha256: [u8; 32],
    response_sha256: [u8; 32],
    container_id: String,
    created: String,
    instance: String,
    deployment: String,
    target: String,
    defaults_sha256: String,
}

impl Checkpoint {
    fn matches(&self, intent: &[u8], instance: &str, deployment: &str) -> Result<(), Error> {
        let expected: [u8; 32] = Sha256::digest(intent).into();
        require(
            self.version == 2
                && self.kind == "podman-stopped-checkpoint"
                && self.inhibited
                && self.intent_sha256 == expected
                && self.instance == instance
                && self.deployment == deployment
                && full_id(&self.container_id)
                && full_id(&self.target)
                && full_id(&self.defaults_sha256),
        )
    }

    async fn verify_stopped(
        &self,
        observed: &PodmanObservation<'_>,
        label: &str,
        network: Option<&RetainedNamespace>,
    ) -> Result<(), Error> {
        let (target, created) = verify_stopped(
            observed,
            &self.container_id,
            &self.deployment,
            label,
            network,
        )
        .await?;
        require(target == self.target && created == self.created)
    }

    fn guarded_receipt(&self) -> Result<String, Error> {
        let mut handoff = serde_json::to_value(self).map_err(|_| Error::Approval)?;
        handoff["kind"] = json!("podman-stopped-receipt");
        handoff["guard_installed"] = json!(true);
        Ok(handoff.to_string())
    }
}

async fn verify_stopped(
    observed: &PodmanObservation<'_>,
    container: &str,
    deployment: &str,
    label: &str,
    network: Option<&RetainedNamespace>,
) -> Result<(String, String), Error> {
    Ok(match network {
        Some(retained) => {
            observed
                .verify_reserved_stopped(container, deployment, NAME, label, retained.view()?, None)
                .await?
        }
        None => {
            observed
                .verify_stopped(container, deployment, NAME, label)
                .await?
        }
    })
}

async fn create(sources: &Sources, barrier: &Barrier) -> Result<(), Error> {
    sources.require_bound_acquisition()?;
    let profile = &sources.profile;
    let setup = profile.setup();
    let plan = &sources.plan;
    let nonce = if let Some(rule) = &plan.guard_rule {
        Guard::validate_rule(rule)?;
        barrier.checkpoint()?.fresh()?;
        Some(guard_nonce(&setup.slice)?)
    } else {
        None
    };
    let instance = profile.unbound(sources.inventory())?;
    let label = &setup.slice["palladium".len()..setup.slice.len() - ".slice".len()];
    let payload = Payload::new(
        setup,
        label,
        sources.network.as_ref().map(RetainedNamespace::path),
    )?;
    let check = || {
        sources
            .check()
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    };
    let ready = profile.prepare(&instance, &check).await?;
    sources.authorize()?;
    ready.configuration(&sources.config)?;
    ready.check()?;
    if let Some(retained) = &sources.network {
        ready.reserved_network(Path::new(retained.path()), retained.identity()?)?;
    }
    let receipt = barrier.receipt()?;
    receipt.fresh()?;
    let version = if nonce.is_some() { 2 } else { 1 };
    let intent = intent(sources, &payload, version);
    require(intent.len() <= 4096)?;
    let held =
        barrier.persist_checked(intent.as_bytes(), || sources.require_bound_acquisition())?;
    let verify = || barrier.verify(&held, intent.as_bytes());
    verify()?;
    let (sent, stream) = ready.connect_once().await?;
    let recheck = || {
        sources.authorize()?;
        sources.require_bound_acquisition()?;
        sent.configuration(&sources.config)?;
        sent.check()?;
        if let Some(retained) = &sources.network {
            sent.reserved_network(Path::new(retained.path()), retained.identity()?)?;
        }
        barrier.receipt()?.fresh()?;
        verify()?;
        // A synchronous check can consume the rest of the dispatch window.
        sources.current()
    };
    let reply = payload.send(stream, recheck).await?;
    verify()?;
    let (target, created) = verify_stopped(
        &sent,
        &reply.id,
        &plan.deployment,
        label,
        sources.network.as_ref(),
    )
    .await?;
    if nonce.is_some() {
        let record = Checkpoint {
            version,
            kind: "podman-stopped-checkpoint".into(),
            inhibited: true,
            intent_sha256: Sha256::digest(intent.as_bytes()).into(),
            response_sha256: reply.digest,
            container_id: reply.id,
            created,
            instance: setup.instance.clone(),
            deployment: plan.deployment.clone(),
            target,
            defaults_sha256: sent.defaults_digest()?,
        };
        let checkpoint = barrier.checkpoint()?;
        let bytes = serde_json::to_vec(&record).map_err(|_| Error::Approval)?;
        require(bytes.len() <= 4096)?;
        let pinned = checkpoint.persist_checked(&bytes, recheck)?;
        let check = || {
            verify()?;
            checkpoint.verify(&pinned, &bytes)
        };
        return finish_guard(sources, &receipt, &sent, &record, check, false).await;
    }
    let handoff = json!({
        "version":1,"kind":"podman-stopped-receipt","inhibited":true,
        "intent_sha256":<[u8;32]>::from(Sha256::digest(intent.as_bytes())),
        "response_sha256":reply.digest,"container_id":reply.id,"created":created,
        "instance":setup.instance,"deployment":plan.deployment,"target":target,
    })
    .to_string();
    require(handoff.len() <= 4096)?;
    recheck()?;
    let published = receipt.persist_checked(handoff.as_bytes(), || {
        sent.configuration(&sources.config)?;
        sent.check()?;
        verify()?;
        sources.current()
    })?;
    receipt.verify(&published, handoff.as_bytes())?;
    verify()?;
    sent.check()?;
    Ok(())
}

async fn recover(sources: &Sources, barrier: &Barrier) -> Result<(), Error> {
    let profile = &sources.profile;
    let setup = profile.setup();
    let plan = &sources.plan;
    let rule = plan.guard_rule.as_ref().ok_or(Error::Approval)?;
    Guard::validate_rule(rule)?;
    guard_nonce(&setup.slice)?;
    let label = &setup.slice["palladium".len()..setup.slice.len() - ".slice".len()];
    let payload = Payload::new(
        setup,
        label,
        sources.network.as_ref().map(RetainedNamespace::path),
    )?;
    let (held, expected) = barrier.previous()?;
    require(expected == intent(sources, &payload, 2).as_bytes())?;
    let checkpoint = barrier.checkpoint()?;
    let (pinned, bytes) = checkpoint.previous()?;
    require(bytes.first() == Some(&b'{') && bytes.len() <= 4096)?;
    let record: Checkpoint = serde_json::from_slice(&bytes).map_err(|_| Error::Approval)?;
    record.matches(&expected, &setup.instance, &plan.deployment)?;
    let receipt = barrier.receipt()?;
    receipt.fresh()?;
    let verify = || {
        barrier.verify(&held, &expected)?;
        checkpoint.verify(&pinned, &bytes)
    };
    let check = || {
        sources
            .check()
            .and_then(|()| verify())
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    };
    let instance = profile.unbound(sources.inventory())?;
    let observed = profile
        .observe_stopped(&instance, &check, &record.defaults_sha256)
        .await?;
    finish_guard(sources, &receipt, &observed, &record, verify, true).await
}

async fn finish_guard(
    sources: &Sources,
    receipt: &Barrier,
    observed: &PodmanObservation<'_>,
    record: &Checkpoint,
    verify: impl Fn() -> Result<(), Error>,
    recovery: bool,
) -> Result<(), Error> {
    let setup = sources.profile.setup();
    let plan = &sources.plan;
    let nonce = guard_nonce(&setup.slice)?;
    let label = &setup.slice["palladium".len()..setup.slice.len() - ".slice".len()];
    let guard = Guard::new(
        Binding {
            engine: Engine::Podman,
            owner_uid: setup.uid,
            target: Target {
                kind: WorkloadKind::Container,
                id: record.target.clone(),
            },
            container_id: record.container_id.clone(),
            nonce,
            generation: plan.generation,
        },
        plan.guard_rule.as_ref().ok_or(Error::Approval)?,
    )?;
    let check = || {
        sources.authorize()?;
        observed.configuration(&sources.config)?;
        observed.check()?;
        if let Some(retained) = &sources.network {
            observed.reserved_network(Path::new(retained.path()), retained.identity()?)?;
        }
        verify()?;
        sources.current()
    };
    receipt.fresh()?;
    record
        .verify_stopped(observed, label, sources.network.as_ref())
        .await?;
    check()?;
    let recovered = recovery
        .then(|| guard.admit_pinned(observed.parent()).ok())
        .flatten();
    // Installation refuses existing pins or hooks; partial state needs manual reconciliation.
    if recovered.is_none() {
        guard.install_pinned(observed.parent())?;
    }
    record
        .verify_stopped(observed, label, sources.network.as_ref())
        .await?;
    let admission = match recovered {
        Some(admission) => admission,
        None => guard.admit_pinned(observed.parent())?,
    };
    let bytes = record.guarded_receipt()?;
    require(bytes.len() <= 4096)?;
    check()?;
    let published = receipt.persist_guarded(
        bytes.as_bytes(),
        check,
        || Ok(guard.recheck_pinned_admission(&admission, observed.parent())?),
        || sources.current(),
    )?;
    receipt.verify(&published, bytes.as_bytes())?;
    verify()?;
    observed.check()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_requires_checkpoint_from_the_exact_intent_and_deployment() {
        let mut record = Checkpoint {
            version: 2,
            kind: "podman-stopped-checkpoint".into(),
            inhibited: true,
            intent_sha256: Sha256::digest(b"approved intent").into(),
            response_sha256: [1; 32],
            container_id: "a".repeat(64),
            created: "recorded creation time".into(),
            instance: "owner".into(),
            deployment: "workload".into(),
            target: "b".repeat(64),
            defaults_sha256: "c".repeat(64),
        };
        assert!(
            record
                .matches(b"approved intent", "owner", "workload")
                .is_ok()
        );
        assert!(
            record
                .matches(b"another intent", "owner", "workload")
                .is_err()
        );
        assert!(
            record
                .matches(b"approved intent", "owner", "other")
                .is_err()
        );
        record.kind = "podman-stopped-receipt".into();
        assert!(
            record
                .matches(b"approved intent", "owner", "workload")
                .is_err()
        );
    }

    #[test]
    fn guard_nonce_requires_a_canonical_nonzero_slice_name() {
        let canonical = Guard::slice([0x1a; 16]);
        assert_eq!(guard_nonce(&canonical).unwrap(), [0x1a; 16]);
        for invalid in [
            Guard::slice([0; 16]),
            canonical.to_ascii_uppercase(),
            canonical.replace(".slice", "00.slice"),
            canonical.replace("palladium", "../palladium"),
        ] {
            assert!(guard_nonce(&invalid).is_err());
        }
    }
}
