//! The supervisor drains stdout and times out stalled children independently.
//! Budget one poll delay and one collection deadline between complete frames.

use std::io::{self, Cursor, Write};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::inventory::{Inventory, POLL, Report};

// Concurrent sources can each spend 6s on hints and 12s collecting a snapshot.
const CYCLE_LIMIT: Duration = Duration::from_secs(24);
pub(super) const FRAME_BYTES: usize = 1024 * 1024;

#[derive(Serialize)]
pub(super) struct Frame<'a> {
    version: u8,
    sequence: u64,
    #[serde(flatten)]
    payload: Payload<'a>,
}

#[cfg(all(
    debug_assertions,
    any(
        feature = "fixture-watcher-exchange",
        all(test, feature = "fixture-watcher-pause")
    )
))]
impl<'a> Frame<'a> {
    pub(super) fn snapshot(sequence: u64, report: &'a Report) -> Self {
        Self {
            version: 1,
            sequence,
            payload: Payload::Snapshot { report },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Payload<'a> {
    Snapshot { report: &'a Report },
    Heartbeat { revision: &'a str },
}

struct Stream {
    sequence: u64,
    previous: Option<String>,
    buffer: Vec<u8>,
}

impl Stream {
    fn new() -> Self {
        Self {
            sequence: 0,
            previous: None,
            buffer: vec![0; FRAME_BYTES],
        }
    }

    fn emit(&mut self, report: Report, start: Instant, mut out: impl Write) -> io::Result<()> {
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("inventory sequence exhausted"))?;
        let payload = if self.previous.as_ref() == Some(&report.revision) {
            Payload::Heartbeat {
                revision: &report.revision,
            }
        } else {
            Payload::Snapshot { report: &report }
        };
        let frame = Frame {
            version: 1,
            sequence,
            payload,
        };
        // A fixed slice rejects oversized JSON or its final LF before touching stdout.
        let mut bytes = Cursor::new(self.buffer.as_mut_slice());
        serde_json::to_writer(&mut bytes, &frame)
            .map_err(io::Error::from)
            .and_then(|_| bytes.write_all(b"\n"))
            .map_err(|error| {
                if error.kind() == io::ErrorKind::WriteZero {
                    io::ErrorKind::FileTooLarge.into()
                } else {
                    error
                }
            })?;
        let length = bytes.position() as usize;
        if start.elapsed() >= CYCLE_LIMIT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        out.write_all(&self.buffer[..length])?;
        out.flush()?;
        self.previous = Some(report.revision);
        self.sequence = sequence;
        Ok(())
    }
}

pub(crate) async fn run(mut inventory: Inventory) -> io::Result<()> {
    let mut stream = Stream::new();
    loop {
        let start = Instant::now();
        let report = tokio::time::timeout(CYCLE_LIMIT, inventory.sample())
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        stream.emit(report, start, io::stdout().lock())?;
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Config, Source};

    #[test]
    fn completed_cycles_match_the_v1_stream_and_a_new_child_starts_at_one() {
        let mut inventory = Inventory::default();
        let mut stream = Stream::new();
        let mut output = Vec::new();
        for _ in 0..2 {
            stream
                .emit(inventory.report().unwrap(), Instant::now(), &mut output)
                .unwrap();
        }
        let config = serde_json::json!({"version":1,"instances":[{
            "id":"docker-main","runtime":"docker","owner_uid":0,"socket":"/run/docker.sock",
            "bindings":[{"deployment":"worker","container_id":"a".repeat(64)}]
        }]});
        let instance = Config::parse(config.to_string().as_bytes())
            .unwrap()
            .instances
            .remove(0);
        inventory
            .sources
            .insert(instance.id.clone(), Source::new(instance, 1));
        stream
            .emit(inventory.report().unwrap(), Instant::now(), &mut output)
            .unwrap();
        let fixture = include_bytes!("../../tests/fixtures/stream-v1.ndjson");
        assert_eq!(output, fixture);

        let mut restart = Vec::new();
        Stream::new()
            .emit(
                Inventory::default().report().unwrap(),
                Instant::now(),
                &mut restart,
            )
            .unwrap();
        assert_eq!(
            restart,
            fixture
                .split_inclusive(|&byte| byte == b'\n')
                .next()
                .unwrap()
        );
    }

    #[test]
    fn limit_includes_lf_and_rejects_oversized_frames_before_writing() {
        let mut empty = Vec::new();
        Stream::new()
            .emit(Report::default(), Instant::now(), &mut empty)
            .unwrap();
        for extra in 0..=2 {
            let report = Report {
                revision: "a".repeat(FRAME_BYTES - empty.len() + extra),
                ..Report::default()
            };
            let mut out = Vec::new();
            let result = Stream::new().emit(report, Instant::now(), &mut out);
            if extra == 0 {
                result.unwrap();
                assert_eq!(out.len(), FRAME_BYTES);
                assert_eq!(out.last(), Some(&b'\n'));
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
                assert!(out.is_empty());
            }
        }
    }

    #[test]
    fn failed_output_cannot_advance_the_stream() {
        let mut stream = Stream::new();
        let mut closed = &mut [][..];
        assert!(
            stream
                .emit(Report::default(), Instant::now(), &mut closed)
                .is_err()
        );
        assert_eq!(stream.sequence, 0);
        assert!(stream.previous.is_none());
    }

    #[test]
    fn expired_cycle_and_exhausted_sequence_never_publish() {
        let mut stream = Stream::new();
        let mut out = Vec::new();
        let start = Instant::now() - CYCLE_LIMIT;
        let error = stream.emit(Report::default(), start, &mut out).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        stream.sequence = u64::MAX;
        assert!(
            stream
                .emit(Report::default(), Instant::now(), &mut out)
                .is_err()
        );
        assert!(out.is_empty());
    }
}
