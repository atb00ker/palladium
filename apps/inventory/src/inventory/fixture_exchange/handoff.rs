//! Live handoff phases for the disposable worker and its tests.
#[cfg(feature = "fixture-watcher-resume")]
mod resume;

use std::fs::File;
#[cfg(feature = "fixture-watcher-exchange")]
use std::io::Write;
use std::io::{self, BufRead};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::inventory::fixture_exchange::{
    BASELINE, Challenge, Producer, exact_report, request, same_config, selected,
};
#[cfg(feature = "fixture-watcher-exchange")]
use crate::inventory::fixture_exchange::{Message, emit};
use crate::inventory::fixture_pause::Pause;
use crate::inventory::{Config, Report};
#[cfg(feature = "fixture-watcher-exchange")]
use crate::inventory::{Inventory, stream::Frame};

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Release {
    Release { request: Challenge },
}

struct Scope {
    expected: Challenge,
    config: Config,
    deadline: Instant,
}

impl Scope {
    fn check<'a>(&self, producer: &'a Producer) -> io::Result<&'a Pause> {
        unexpired(self.deadline)?;
        producer.check_config()?;
        if self.expected.boot != producer.boot
            || self.expected.watcher != producer.watcher
            || self.expected.owner != producer.owner
            || !same_config(&self.config, &producer.config)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        producer
            .inventory
            .pause
            .as_ref()
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }

    fn match_request(&mut self, incoming: &Challenge) -> io::Result<()> {
        if incoming.nonce == [0; 16] || incoming.nonce == self.expected.nonce {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.expected.nonce = incoming.nonce;
        if self.expected != *incoming {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        unexpired(self.deadline)
    }
}

fn unexpired(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

pub(super) struct Reading {
    scope: Scope,
    outer: File,
}

pub(super) struct LiveReady(Reading);

pub(super) struct Parked(Scope);

impl Reading {
    pub(super) fn begin(producer: &Producer, deadline: Instant) -> io::Result<Self> {
        unexpired(deadline)?;
        producer.check_config()?;
        let pause = producer
            .inventory
            .pause
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let (outer, held) = pause.shared_fixture(producer.owner)?;
        let expected = Challenge {
            version: 1,
            boot: producer.boot.clone(),
            watcher: producer.watcher.clone(),
            owner: producer.owner,
            sources: selected(&producer.config, producer.owner)?,
            held,
            flushed: BASELINE,
            nonce: [0; 16],
        };
        Ok(Self {
            scope: Scope {
                expected,
                config: producer.config.clone(),
                deadline,
            },
            outer,
        })
    }

    pub(super) fn live(self, producer: &Producer, report: &Report) -> io::Result<LiveReady> {
        let pause = self.scope.check(producer)?;
        pause.recheck_shared_fixture(&self.outer, &self.scope.expected.held)?;
        if !exact_report(report, producer.owner, &self.scope.expected.sources, true) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        unexpired(self.scope.deadline)?;
        Ok(LiveReady(self))
    }
}

impl LiveReady {
    pub(super) fn release(self, producer: &Producer, input: impl BufRead) -> io::Result<Parked> {
        let Reading { mut scope, outer } = self.0;
        unexpired(scope.deadline)?;
        let Release::Release { request: incoming } = request(input)?;
        scope.match_request(&incoming)?;
        scope
            .check(producer)?
            .recheck_shared_fixture(&outer, &scope.expected.held)?;
        unexpired(scope.deadline)?;
        // Only a successful handoff can proceed to a fresh challenge. No
        // inventory refresh runs during either transition.
        drop(outer);
        Ok(Parked(scope))
    }
}

impl Parked {
    pub(super) fn challenge(
        self,
        producer: &Producer,
        input: impl BufRead,
    ) -> io::Result<Challenge> {
        let mut scope = self.0;
        unexpired(scope.deadline)?;
        let incoming: Challenge = request(input)?;
        scope.match_request(&incoming)?;
        if scope.check(producer)?.held(producer.owner)? != scope.expected.held {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        unexpired(scope.deadline)?;
        Ok(incoming)
    }
}

impl Producer {
    #[cfg(feature = "fixture-watcher-exchange")]
    pub(super) async fn live_exchange(
        mut self,
        mut input: impl BufRead,
        mut output: impl Write,
        deadline: Instant,
    ) -> io::Result<Inventory> {
        let reading = Reading::begin(&self, deadline)?;
        self.inventory.refresh(self.config.clone()).await?;
        let baseline = self.inventory.report()?;
        let live = reading.live(&self, &baseline)?;
        emit(
            &mut output,
            Message::LiveReady {
                boot: &self.boot,
                watcher: &self.watcher,
                frame: Frame::snapshot(BASELINE, &baseline),
            },
        )?;
        let parked = live.release(&self, &mut input)?;
        emit(
            &mut output,
            Message::Released {
                echo: &parked.0.expected,
            },
        )?;
        let challenge = parked.challenge(&self, input)?;
        let offline = self.offline_after_release(&challenge).await?;
        unexpired(deadline)?;
        emit(
            &mut output,
            Message::Evidence {
                echo: &challenge,
                frame: Frame::snapshot(BASELINE + 1, &offline),
            },
        )?;
        Ok(self.inventory)
    }

    pub(super) async fn offline_after_release(
        &mut self,
        challenge: &Challenge,
    ) -> io::Result<Report> {
        self.check_config()?;
        let pause = self
            .inventory
            .pause
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let blocked = pause.blocked_cycle(self.owner, &challenge.held)?;
        if self
            .config
            .instances
            .iter()
            .any(|source| !blocked.includes(source))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // Even if EX is lost during this refresh, it must never reach Podman.
        self.inventory
            .refresh_sources(self.config.clone(), Some(blocked))
            .await?;
        let report = self.inventory.report()?;
        self.check_config()?;
        if self.held()? != challenge.held
            || !exact_report(&report, self.owner, &challenge.sources, false)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(report)
    }
}
