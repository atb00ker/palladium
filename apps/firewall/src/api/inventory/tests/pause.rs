//! Consumer side only. A trusted producer is modeled by passing the private
//! challenge and its forced snapshot together. V1 alone cannot attest a pause.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use palladium_firewall::contract::v2::{self, ErrorCode};
use palladium_firewall::rules::Mode;
use serde_json::{Value, json};

use crate::api::inventory::{
    Binding, Coverage, Endpoint, Frame, Inventory, Reason, Report, Runtime, Stream, View,
    WATCH_DEADLINE, Workload,
};
use crate::sessions::{Principal, new_token};
use crate::state::tests::{Kernel, flush_test_activity, open};
use crate::state::{Shared, lock};

pub(in crate::api::inventory) mod wire;

const UID: u32 = 1201;
const SLOTS: [(&str, &str); 2] = [("one", "a"), ("two", "b")];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Challenge {
    boot: String,
    uid: u32,
    nonce: String,
    slots: [(&'static str, &'static str); 2],
    // Sender high-water mark includes frames still buffered for delivery.
    emitted: u64,
    watcher: Arc<str>,
}

impl Challenge {
    fn new(stream: &Stream, emitted: u64) -> Self {
        Self {
            boot: "d698d5b1-dcec-4005-842b-50e1ae2f58de".into(),
            uid: UID,
            nonce: new_token().unwrap(),
            slots: SLOTS,
            emitted,
            watcher: Arc::clone(&stream.watcher),
        }
    }

    fn offline(&self, report: &Report) -> bool {
        let expected = self
            .slots
            .iter()
            .map(|(slot, id)| (*slot, BTreeSet::from([id.repeat(64)])))
            .collect();
        exact_offline(report, self.uid, expected)
    }
}

fn exact_offline(
    report: &Report,
    owner: u32,
    mut missing: BTreeMap<&str, BTreeSet<String>>,
) -> bool {
    if missing.is_empty()
        || missing
            .keys()
            .any(|source| !matches!(report.endpoints.get(*source), Some(Endpoint::Offline)))
    {
        return false;
    }
    for row in &report.workloads {
        let targets = missing.get_mut(row.instance.as_str());
        if targets.is_none() && (row.owner_uid != owner || row.runtime != Runtime::Podman) {
            continue;
        }
        if row.owner_uid != owner
            || row.runtime != Runtime::Podman
            || !matches!(row.reason, Reason::RuntimeOffline)
            || !matches!(row.coverage, Coverage::Offline)
            || row.incarnation.is_some()
            || !targets.is_some_and(|targets| targets.remove(&row.target.id))
        {
            return false;
        }
    }
    missing.values().all(BTreeSet::is_empty)
}

struct Delivery {
    echo: Challenge,
    frame: Value,
}

fn acknowledge(
    shared: &Shared<Kernel>,
    stream: &mut Stream,
    request: &Challenge,
    delivery: Delivery,
) -> Option<(Challenge, u64)> {
    if delivery.echo != *request
        || !Arc::ptr_eq(&delivery.echo.watcher, &request.watcher)
        || !Arc::ptr_eq(&request.watcher, &stream.watcher)
    {
        return None;
    }
    let frame: Frame = serde_json::from_value(delivery.frame).ok()?;
    let Frame::Snapshot {
        sequence,
        ref report,
        ..
    } = frame
    else {
        return None;
    };
    if sequence != request.emitted.checked_add(1)? || !request.offline(report) {
        return None;
    }
    install_expire(shared, stream, frame)?;
    Some((delivery.echo, sequence))
}

fn install_expire(shared: &Shared<Kernel>, stream: &mut Stream, frame: Frame) -> Option<View> {
    let mut state = lock(shared);
    let installed = {
        let mut current = state.inventory.lock();
        let previous = current.as_ref()?;
        if !Arc::ptr_eq(&previous.watcher, &stream.watcher)
            || !Arc::ptr_eq(&previous.report, stream.report.as_ref()?)
            || previous.seen.elapsed() > WATCH_DEADLINE
        {
            return None;
        }
        let installed = stream.ingest(frame, Instant::now()).ok()?;
        *current = Some(installed.clone());
        installed
    };
    // expire() consults inventory itself. Never hold that lock over rollback.
    state.expire();
    if state.api_status().get("reason").is_some() {
        return None;
    }
    let current = state.inventory.lock();
    let view = current.as_ref()?;
    if !Arc::ptr_eq(&view.report, &installed.report)
        || !Arc::ptr_eq(&view.watcher, &installed.watcher)
        || view.seen != installed.seen
        || view.seen.elapsed() > WATCH_DEADLINE
    {
        return None;
    }
    Some(installed)
}

fn snapshot_frame(sequence: u64, reason: &str, revision: &str) -> Value {
    let endpoint = if reason == "runtime_offline" {
        "offline"
    } else {
        "online"
    };
    let row = |instance, id: &str, uid, reason| {
        let live = reason == "first_packet_unverified";
        json!({
            "target":{"kind":"container","id":id.repeat(64)}, "instance":instance,
            "runtime":"podman","owner_uid":uid,"display_name":instance,
            "incarnation":live.then(|| "e".repeat(64)),
            "coverage":if live {"unsupported"} else {"offline"}, "reason":reason
        })
    };
    json!({"kind":"snapshot","version":1,"sequence":sequence,"report":{
        "revision":revision.repeat(64),
        "endpoints":{"one":endpoint,"two":endpoint,"other":"online"},
        "workloads":[row("one","a",UID,reason), row("two","b",UID,reason),
                     row("other","c",1302,"first_packet_unverified")]
    }})
}

fn install(stream: &mut Stream, inventory: &Inventory, frame: Value) -> View {
    let view = stream
        .ingest(serde_json::from_value(frame).unwrap(), Instant::now())
        .unwrap();
    *inventory.lock() = Some(view.clone());
    view
}

#[test]
fn acknowledgment_requires_installation_and_successful_rollback() {
    for fail in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let shared = Arc::new(Mutex::new(open(temp.path())));
        let mut stream = Stream::new(new_token().unwrap());
        let inventory = lock(&shared).inventory.clone();
        let live = install(
            &mut stream,
            &inventory,
            snapshot_frame(1, "first_packet_unverified", "a"),
        );
        let bind = |row: &Workload| {
            live.bind(&row.target, row.public_incarnation.as_deref())
                .unwrap()
        };
        let first = bind(&live.report.workloads[0]);
        let other = bind(&live.report.workloads[2]);
        let target = first.target.clone();
        let owner = Principal {
            uid: UID,
            grant_generation: Some(1),
        };
        let rule = v2::Rule {
            mode: Mode::Allow,
            sites: vec![],
        };
        let revision = {
            let mut state = lock(&shared);
            let initial = state
                .container_candidate(target.id.clone(), Some(rule))
                .unwrap();
            state
                .api_container_change(initial, vec![first], "owner", owner, true, || true)
                .unwrap();
            let stopped = install(
                &mut stream,
                &inventory,
                snapshot_frame(2, "container_stopped", "b"),
            );
            let binding = stopped.bind(&target, None).unwrap();
            let removal = state.container_candidate(target.id.clone(), None).unwrap();
            let trial = state
                .api_container_change(removal, vec![binding], "owner", owner, false, || true)
                .unwrap();
            assert_eq!(state.api_status()["pending"]["confirmable"], true);
            if fail {
                state.enforcer.reject_apps = Some(state.policy.apps.len());
            }
            trial["pending"]["revision"].as_str().unwrap().to_owned()
        };
        let request = Challenge::new(&stream, 2);
        let delivery = Delivery {
            echo: request.clone(),
            frame: snapshot_frame(3, "runtime_offline", "c"),
        };
        let ack = acknowledge(&shared, &mut stream, &request, delivery);
        let mut state = lock(&shared);
        assert!(Binding::current(&[other], &inventory));
        assert_eq!(state.api_export().containers.len(), 1);
        let rules = state.api_rules(false);
        let selected = rules["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["target"]["id"] == target.id)
            .unwrap();
        assert_eq!(selected["pending"], fail);
        assert_eq!(selected["coverage"], "offline");
        if fail {
            assert!(ack.is_none());
            assert_eq!(state.api_status()["reason"], "policy_recovery_failed");
            assert_eq!(state.api_status()["pending"]["confirmable"], false);
        } else {
            assert_eq!(ack, Some((request, 3)));
            assert!(state.trial_session().is_none());
            assert_eq!(
                state
                    .api_finish(&revision, "owner", owner, true, false, || true)
                    .unwrap_err()
                    .code,
                ErrorCode::ConfirmationExpired
            );
        }
        flush_test_activity(&state);
    }
}

#[test]
fn acknowledgment_requires_a_fresh_full_snapshot_on_the_same_connection() {
    let temp = tempfile::tempdir().unwrap();
    let shared = Arc::new(Mutex::new(open(temp.path())));
    let inventory = lock(&shared).inventory.clone();
    let mut stream = Stream::new(new_token().unwrap());
    let first = snapshot_frame(1, "container_stopped", "a");
    let buffered = snapshot_frame(2, "runtime_offline", "b");
    install(&mut stream, &inventory, first.clone());
    // Frame 2 already left the sender before the request.
    let request = Challenge::new(&stream, 2);
    let send = |stream: &mut Stream, echo, frame| {
        acknowledge(&shared, stream, &request, Delivery { echo, frame })
    };
    assert!(send(&mut stream, request.clone(), buffered.clone()).is_none());
    install(&mut stream, &inventory, buffered.clone());
    let heartbeat = json!({"kind":"heartbeat","version":1,"sequence":3,"revision":"b".repeat(64)});
    assert!(send(&mut stream, request.clone(), heartbeat).is_none());
    let forced = snapshot_frame(3, "runtime_offline", "b");
    for wrong in [
        Challenge {
            uid: 1302,
            ..request.clone()
        },
        Challenge {
            boot: new_token().unwrap(),
            ..request.clone()
        },
        Challenge {
            nonce: new_token().unwrap(),
            ..request.clone()
        },
        Challenge {
            slots: [("one", "a"), ("two", "c")],
            ..request.clone()
        },
    ] {
        assert!(send(&mut stream, wrong, forced.clone()).is_none());
    }
    for (field, value) in [
        ("/report/endpoints/two", json!("online")),
        ("/report/workloads/1/instance", json!("three")),
        ("/report/workloads/1/owner_uid", json!(1302)),
        ("/report/workloads/1/target/id", json!("d".repeat(64))),
        ("/report/workloads/1/reason", json!("container_stopped")),
        ("/report/workloads/1/incarnation", json!("e".repeat(64))),
        ("/report/workloads/2/owner_uid", json!(UID)),
    ] {
        let mut invalid = forced.clone();
        *invalid.pointer_mut(field).unwrap() = value;
        assert!(
            send(&mut stream, request.clone(), invalid).is_none(),
            "{field}"
        );
    }
    let mut missing = forced.clone();
    missing["report"]["workloads"]
        .as_array_mut()
        .unwrap()
        .remove(1);
    assert!(send(&mut stream, request.clone(), missing).is_none());
    let mut extra = forced.clone();
    extra["nonce"] = json!(request.nonce);
    assert!(send(&mut stream, request.clone(), extra).is_none());

    // Even the same watcher string and sequence do not transfer the request.
    let mut replacement = Stream::new(stream.watcher.to_string());
    let other = Inventory::default();
    install(&mut replacement, &other, first);
    install(&mut replacement, &other, buffered);
    assert!(send(&mut replacement, request.clone(), forced.clone()).is_none());
    let saved = inventory.lock().replace(other.snapshot().unwrap());
    assert!(send(&mut stream, request.clone(), forced.clone()).is_none());
    *inventory.lock() = saved;
    assert_eq!(stream.sequence, 2);
    assert_eq!(
        send(&mut stream, request.clone(), forced.clone()),
        Some((request.clone(), 3))
    );
    assert!(send(&mut stream, request.clone(), forced).is_none());
    flush_test_activity(&lock(&shared));
}
