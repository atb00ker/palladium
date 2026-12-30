//! A single resumed snapshot for a distinct, opt-in installed worker.
#[cfg(test)]
mod tests;

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::inventory::fixture_exchange::handoff::{Reading, unexpired};
use crate::inventory::fixture_exchange::{
    BASELINE, Challenge, Message, Producer, emit, exact_report, request,
};
use crate::inventory::stream::Frame;

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Resume {
    Resume { request: Challenge },
}

fn next_challenge(
    mut previous: Challenge,
    release: [u8; 16],
    input: impl io::BufRead,
) -> io::Result<Challenge> {
    let Resume::Resume { request: next } = request(input)?;
    if next.nonce == [0; 16] || next.nonce == previous.nonce || next.nonce == release {
        return Err(io::ErrorKind::InvalidData.into());
    }
    previous.nonce = next.nonce;
    previous.flushed = BASELINE + 1;
    // The marker transition is checked independently under the new SH.
    previous.held = next.held.clone();
    if previous != next {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(next)
}

impl Producer {
    pub(in crate::inventory::fixture_exchange) async fn resume_exchange(
        mut self,
        input: &mut BufReader<impl Read>,
        mut output: impl Write,
        deadline: Instant,
        peer: impl Fn() -> io::Result<()>,
    ) -> io::Result<File> {
        let boundary = |producer: &Self, buffered: &[u8]| {
            if !buffered.is_empty() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            producer.check_config()?;
            peer()?;
            unexpired(deadline)
        };
        boundary(&self, input.buffer())?;
        let reading = Reading::begin(&self, deadline)?;
        self.inventory.refresh(self.config.clone()).await?;
        let baseline = self.inventory.report()?;
        let live = reading.live(&self, &baseline)?;
        boundary(&self, input.buffer())?;
        emit(
            &mut output,
            Message::LiveReady {
                boot: &self.boot,
                watcher: &self.watcher,
                frame: Frame::snapshot(BASELINE, &baseline),
            },
        )?;
        let parked = live.release(&self, &mut *input)?;
        let release = parked.0.expected.nonce;
        boundary(&self, input.buffer())?;
        emit(
            &mut output,
            Message::Released {
                echo: &parked.0.expected,
            },
        )?;
        let challenge = parked.challenge(&self, &mut *input)?;
        boundary(&self, input.buffer())?;
        let offline = self.offline_after_release(&challenge).await?;
        boundary(&self, input.buffer())?;
        emit(
            &mut output,
            Message::Evidence {
                echo: &challenge,
                frame: Frame::snapshot(BASELINE + 1, &offline),
            },
        )?;

        // EOF and "done" are terminal only after sequence 3 in this lane.
        let prior = challenge.held.clone();
        let next = next_challenge(challenge, release, &mut *input)?;
        boundary(&self, input.buffer())?;
        let pause = self
            .inventory
            .pause
            .as_mut()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let (reader, cycle) = pause.resume_cycle(self.owner, &prior, &next.held)?;
        if self
            .config
            .instances
            .iter()
            .any(|source| !cycle.includes(source))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        boundary(&self, input.buffer())?;
        self.inventory
            .refresh_sources(self.config.clone(), Some(cycle))
            .await?;
        let fresh = self.inventory.report()?;
        let [before] = baseline.workloads.as_slice() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let [after] = fresh.workloads.as_slice() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let sequence = BASELINE + 2;
        if !exact_report(&fresh, self.owner, &next.sources, true)
            || fresh.revision == baseline.revision
            || fresh.revision == offline.revision
            || after.incarnation == before.incarnation
            || after.target.id != before.target.id
            || after.display_name != before.display_name
            || self.inventory.cycle != sequence
            || !self
                .inventory
                .sources
                .get(&after.instance)
                .is_some_and(|source| source.epoch == sequence && source.snapshot.is_some())
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.inventory
            .pause
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?
            .recheck_shared_fixture(&reader, &next.held)?;
        boundary(&self, input.buffer())?;
        emit(
            &mut output,
            Message::Resumed {
                echo: &next,
                descriptor: reader.as_raw_fd(),
                frame: Frame::snapshot(sequence, &fresh),
            },
        )?;
        Ok(reader)
    }
}
