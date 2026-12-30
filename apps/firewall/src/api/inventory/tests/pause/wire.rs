//! Decode the producer fixture into the real daemon stream. Transport and
//! exclusive-lock provenance belong to the future installed lab controller.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use palladium_firewall::contract::MAX_REQUEST;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::inventory::tests::pause::{UID, exact_offline, install_expire};
use crate::api::inventory::{Frame, Stream, View, WATCH_DEADLINE};
use crate::sessions::Principal;
use crate::state::tests::{Kernel, flush_test_activity, open};
use crate::state::{Shared, lock};

pub(in crate::api::inventory) mod offline;
mod transport;

const FIXTURE: &str =
    include_str!("../../../../../../inventory/tests/fixtures/private-pause.ndjson");

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::api::inventory) struct SourceSet {
    pub(in crate::api::inventory) instance: String,
    pub(in crate::api::inventory) targets: Vec<String>,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::api::inventory) struct Held {
    pub(in crate::api::inventory) directory: (u64, u64),
    pub(in crate::api::inventory) lock: (u64, u64),
    pub(in crate::api::inventory) marker: (u64, u64),
    pub(in crate::api::inventory) generation: u64,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::api::inventory) struct Request {
    pub(in crate::api::inventory) version: u8,
    pub(in crate::api::inventory) boot: String,
    pub(in crate::api::inventory) watcher: String,
    pub(in crate::api::inventory) owner: u32,
    pub(in crate::api::inventory) sources: Vec<SourceSet>,
    pub(in crate::api::inventory) held: Held,
    pub(in crate::api::inventory) flushed: u64,
    pub(in crate::api::inventory) nonce: [u8; 16],
}

impl Request {
    pub(in crate::api::inventory) fn matches(&self, frame: &Frame, expected: u64) -> bool {
        let Frame::Snapshot {
            sequence, report, ..
        } = frame
        else {
            return false;
        };
        if *sequence != expected || self.owner == 0 {
            return false;
        }
        let targets: BTreeMap<_, BTreeSet<_>> = self
            .sources
            .iter()
            .map(|source| {
                (
                    source.instance.as_str(),
                    source.targets.iter().cloned().collect(),
                )
            })
            .collect();
        targets.len() == self.sources.len()
            && self.sources.iter().all(|source| {
                !source.targets.is_empty()
                    && targets[source.instance.as_str()].len() == source.targets.len()
            })
            && exact_offline(report, self.owner, targets)
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Message {
    Ready {
        boot: String,
        watcher: String,
        frame: Frame,
    },
    Evidence {
        echo: Request,
        frame: Frame,
    },
}

fn message(input: &mut impl BufRead) -> Option<Message> {
    let mut line = Vec::new();
    input
        .take(MAX_REQUEST + 1)
        .read_until(b'\n', &mut line)
        .ok()?;
    if line.len() as u64 > MAX_REQUEST || !line.ends_with(b"\n") {
        return None;
    }
    serde_json::from_slice(&line).ok()
}

pub(in crate::api::inventory) struct Awaiting {
    request: Request,
    watcher: Arc<str>,
}

impl Awaiting {
    pub(in crate::api::inventory) fn begin(
        request: Request,
        input: &mut impl BufRead,
    ) -> Option<(Self, Stream, View)> {
        let Message::Ready {
            boot,
            watcher,
            frame,
        } = message(input)?
        else {
            return None;
        };
        if boot != request.boot
            || watcher != request.watcher
            || request.version != 1
            || request.flushed != 1
            || request.nonce == [0; 16]
            || !request.matches(&frame, 1)
        {
            return None;
        }
        let mut stream = Stream::new(watcher);
        let view = stream.ingest(frame, Instant::now()).ok()?;
        Some((
            Self {
                request,
                watcher: Arc::clone(&stream.watcher),
            },
            stream,
            view,
        ))
    }

    fn finish(
        self,
        shared: &Shared<Kernel>,
        stream: &mut Stream,
        input: &mut impl BufRead,
    ) -> Option<View> {
        let frame = self.evidence(stream, input)?;
        install_expire(shared, stream, frame)
    }

    pub(in crate::api::inventory) fn request(&self) -> &Request {
        &self.request
    }

    pub(in crate::api::inventory) fn evidence(
        self,
        stream: &Stream,
        input: &mut impl BufRead,
    ) -> Option<Frame> {
        if !Arc::ptr_eq(&self.watcher, &stream.watcher) || stream.sequence != self.request.flushed {
            return None;
        }
        let Message::Evidence { echo, frame } = message(input)? else {
            return None;
        };
        if echo != self.request
            || !self
                .request
                .matches(&frame, stream.sequence.checked_add(1)?)
        {
            return None;
        }
        Some(frame)
    }
}

fn expected() -> Request {
    Request {
        version: 1,
        boot: "9bbefa8c-73e3-440e-b459-03b3c023498f".into(),
        watcher: "a2879a36-3c21-4da3-8901-f2ac8d5bb5ed".into(),
        owner: UID,
        sources: [
            (
                "one",
                "b3113909f3e98a290d8d46149f7b92fb1162b993799649cecc88b8be7d73b240",
            ),
            (
                "two",
                "e4cc7700c2ff507e1f74b07b9804107a09339f3797f64ad51fe783f9e52fe6ab",
            ),
        ]
        .into_iter()
        .map(|(instance, target)| SourceSet {
            instance: instance.into(),
            targets: vec![target.into()],
        })
        .collect(),
        held: Held {
            directory: (7, 11),
            lock: (7, 12),
            marker: (7, 13),
            generation: 1,
        },
        flushed: 1,
        nonce: [4; 16],
    }
}

#[test]
fn private_messages_require_the_private_bounded_decoder() {
    for line in FIXTURE.lines() {
        assert!(serde_json::from_str::<Frame>(line).is_err());
    }
    let ready = FIXTURE.lines().next().unwrap();
    assert!(message(&mut ready.as_bytes()).is_none());
    let duplicate = ready.replacen('{', "{\"kind\":\"ready\",", 1) + "\n";
    assert!(message(&mut duplicate.as_bytes()).is_none());
    let oversized = vec![b' '; (MAX_REQUEST + 1) as usize];
    assert!(message(&mut oversized.as_slice()).is_none());
}

#[test]
fn producer_wire_installs_exact_view_and_respects_the_global_trial_gate() {
    for pending in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let shared = Arc::new(Mutex::new(open(temp.path())));
        let mut bytes = FIXTURE.as_bytes();
        let (session, mut stream, prior) = Awaiting::begin(expected(), &mut bytes).unwrap();
        {
            let mut state = lock(&shared);
            if pending {
                let on = state.api_status()["on"].as_bool().unwrap();
                state
                    .api_change(
                        None,
                        Some(!on),
                        "other",
                        Principal {
                            uid: 1302,
                            grant_generation: Some(1),
                        },
                        false,
                        || true,
                    )
                    .unwrap();
            }
            *state.inventory.lock() = Some(prior.clone());
        }
        let result = session.finish(&shared, &mut stream, &mut bytes);
        let state = lock(&shared);
        let current = state.inventory.snapshot().unwrap();
        assert_eq!(result.is_none(), pending);
        assert_eq!(state.trial_session().is_some(), pending);
        assert_eq!(stream.sequence, 2);
        assert_ne!(Arc::as_ptr(&current.report), Arc::as_ptr(&prior.report));
        assert_eq!(current.revision(), prior.revision());
        if let Some(view) = result {
            assert!(Arc::ptr_eq(&view.report, &current.report));
            assert_eq!(view.seen, current.seen);
        }
        flush_test_activity(&state);
    }
}

#[test]
fn stale_or_replaced_baseline_and_bad_echo_cannot_install() {
    let temp = tempfile::tempdir().unwrap();
    let shared = Arc::new(Mutex::new(open(temp.path())));
    let baseline = |bytes: &mut &[u8]| Awaiting::begin(expected(), bytes).unwrap();
    for (field, value) in [
        ("/echo/held/generation", json!(2)),
        ("/echo/flushed", json!(0)),
        ("/echo/nonce/0", json!(6)),
        ("/frame/sequence", json!(3)),
        ("/frame/report/workloads/1/target/id", json!("c".repeat(64))),
    ] {
        let mut bytes = FIXTURE.as_bytes();
        let (session, mut stream, prior) = baseline(&mut bytes);
        let inventory = lock(&shared).inventory.clone();
        *inventory.lock() = Some(prior.clone());
        let mut reply: Value = serde_json::from_slice(bytes).unwrap();
        *reply.pointer_mut(field).unwrap() = value;
        assert!(
            session
                .finish(&shared, &mut stream, &mut format!("{reply}\n").as_bytes())
                .is_none()
        );
        assert_eq!(stream.sequence, 1);
        assert!(Arc::ptr_eq(
            &inventory.snapshot().unwrap().report,
            &prior.report
        ));
    }
    for stale in [false, true] {
        let mut bytes = FIXTURE.as_bytes();
        let (session, mut stream, mut prior) = baseline(&mut bytes);
        if stale {
            prior.seen -= WATCH_DEADLINE + Duration::from_secs(1);
        } else {
            let (_, _, other) = baseline(&mut FIXTURE.as_bytes());
            prior.report = other.report;
        }
        *lock(&shared).inventory.lock() = Some(prior);
        assert!(session.finish(&shared, &mut stream, &mut bytes).is_none());
        assert_eq!(stream.sequence, 1);
    }
    flush_test_activity(&lock(&shared));
}
