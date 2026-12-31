//! Debug-only stopped container creation and optional empty guard attachment.
//! A published intent is terminal even if no valid receipt ever arrives.
mod launcher;
mod request;
mod sources;

use std::io;
use std::time::{Duration, Instant};

use palladium_firewall::contract::v2::{Target, WorkloadKind};
use palladium_firewall_guard::{Binding, Engine, Guard};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::linux::managed::barrier::{Attempt, Barrier};
use crate::linux::managed::podman::request::{NAME, Payload, ROUTE};
use crate::linux::managed::podman::sources::Sources;
use crate::linux::managed::{require, require_manual_wrapper, roots};
use crate::linux::{Error, broker, incarnation};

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

pub(in crate::linux) fn run(uid: u32, instance: &str) -> Result<(), Error> {
    broker::host_root(uid)?;
    roots()?;
    require_manual_wrapper()?;
    let owner = incarnation::reserve_owner(uid)?;
    Attempt::fresh(uid)?;
    let barrier = Barrier::open(uid)?;
    barrier.fresh()?;
    barrier.receipt()?.fresh()?;
    let deadline = Instant::now() + LIMIT;
    let sources = Sources::pin(owner, uid, instance, deadline)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout_at(deadline.into(), create(&sources, &barrier))
            .await
            .map_err(|_| Error::Closed)?
    })
}

async fn create(sources: &Sources, barrier: &Barrier) -> Result<(), Error> {
    let profile = &sources.profile;
    let setup = profile.setup();
    let plan = &sources.plan;
    let nonce = if let Some(rule) = &plan.guard_rule {
        Guard::validate_rule(rule)?;
        Some(guard_nonce(&setup.slice)?)
    } else {
        None
    };
    let instance = profile.unbound(sources.inventory())?;
    let label = &setup.slice["palladium".len()..setup.slice.len() - ".slice".len()];
    let payload = Payload::new(setup, label)?;
    let check = || {
        sources
            .check()
            .map_err(|_| io::ErrorKind::PermissionDenied.into())
    };
    let ready = profile.prepare(&instance, &check).await?;
    sources.authorize()?;
    ready.configuration(&sources.config)?;
    ready.check()?;
    let receipt = barrier.receipt()?;
    receipt.fresh()?;
    let version = if nonce.is_some() { 2 } else { 1 };
    let intent = json!({
        "version":version,"kind":"podman-create-intent","inhibited":true,"boot_id":plan.boot_id,
        "owner_uid":setup.uid,"instance":setup.instance,"generation":plan.generation,
        "plan_sha256":sources.plan_digest(),"parent":setup.parent,"method":"POST",
        "route":ROUTE,"body_sha256":payload.digest(),
    })
    .to_string();
    require(intent.len() <= 4096)?;
    let held = barrier.persist(intent.as_bytes())?;
    let verify = || barrier.verify(&held, intent.as_bytes());
    verify()?;
    let (sent, stream) = ready.connect_once().await?;
    let recheck = || {
        sources.authorize()?;
        sent.configuration(&sources.config)?;
        sent.check()?;
        barrier.receipt()?.fresh()?;
        verify()?;
        // A synchronous check can consume the rest of the dispatch window.
        sources.current()
    };
    let reply = payload.send(stream, recheck).await?;
    verify()?;
    let stopped = || sent.verify_stopped(&reply.id, &plan.deployment, NAME, label);
    let (target, created) = stopped().await?;
    let guard = if let (Some(rule), Some(nonce)) = (&plan.guard_rule, nonce) {
        let guard = Guard::new(
            Binding {
                engine: Engine::Podman,
                owner_uid: setup.uid,
                target: Target {
                    kind: WorkloadKind::Container,
                    id: target.clone(),
                },
                container_id: reply.id.clone(),
                nonce,
                generation: plan.generation,
            },
            rule,
        )?;
        recheck()?;
        guard.install_pinned(sent.parent())?;
        let (current_target, current_created) = stopped().await?;
        require(current_target == target && current_created == created)?;
        Some(guard)
    } else {
        None
    };
    let _admission = guard.as_ref().map(Guard::admit).transpose()?;
    let mut handoff = json!({
        "version":version,"kind":"podman-stopped-receipt","inhibited":true,
        "intent_sha256":<[u8;32]>::from(Sha256::digest(intent.as_bytes())),
        "response_sha256":reply.digest,"container_id":reply.id,"created":created,
        "instance":setup.instance,"deployment":plan.deployment,"target":target,
    });
    if guard.is_some() {
        handoff["guard_installed"] = json!(true);
    }
    let handoff = handoff.to_string();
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

#[cfg(test)]
mod tests {
    use super::*;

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
