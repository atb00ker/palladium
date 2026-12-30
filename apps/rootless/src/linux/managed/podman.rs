//! Debug-only metadata creation. No runtime operation, launch or enrollment.
//! A published intent is terminal even if no valid receipt ever arrives.
mod launcher;
mod request;
mod sources;

use std::io;
use std::time::{Duration, Instant};

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::linux::managed::barrier::{Attempt, Barrier};
use crate::linux::managed::podman::request::{NAME, Payload, ROUTE};
use crate::linux::managed::podman::sources::Sources;
use crate::linux::managed::{require, require_manual_wrapper, roots};
use crate::linux::{Error, broker, incarnation};

const LIMIT: Duration = Duration::from_secs(75);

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
    let intent = json!({
        "version":1,"kind":"podman-create-intent","inhibited":true,"boot_id":plan.boot_id,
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
    let (target, created) = sent
        .verify_stopped(&reply.id, &plan.deployment, NAME, label)
        .await?;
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
