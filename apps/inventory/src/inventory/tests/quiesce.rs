//! Test-only reader coordination. Each slot has a private fixture lock
//! and a fake Podman socket. Both peers use the test runner's real UID.
use std::fs::{File, TryLockError};
use std::path::Path;
use std::thread;
use std::time::Instant;

use crate::inventory::tests::{inspect, mock_config, responses, row, runtime, serve_checked};
use crate::inventory::{Inventory, Report, Runtime, Source, runtime as inventory_runtime};

#[cfg(all(feature = "fixture-watcher-pause", debug_assertions))]
mod installed;

fn add_slot(inventory: &mut Inventory, root: &Path, slot: &str) {
    File::create_new(root.join(slot)).unwrap();
    let socket = root.join(format!("{slot}.sock"));
    let mut instance = mock_config(&socket, Runtime::Podman).instances.remove(0);
    instance.id = slot.into();
    inventory
        .sources
        .insert(slot.into(), Source::new(instance, 0));
}

fn pause(root: &Path, slot: &str) -> File {
    let writer = File::open(root.join(slot)).unwrap();
    writer.try_lock().unwrap();
    writer
}

// Try the shared lease before Source::refresh can consult its cache or
// pin the socket. Contention discards the entire snapshot for this slot.
fn poll(
    runtime: &tokio::runtime::Runtime,
    inventory: &mut Inventory,
    root: &Path,
    slot: &str,
) -> Report {
    inventory.cycle += 1;
    let source = inventory.sources.remove(slot).unwrap();
    let reader = File::open(root.join(slot)).unwrap();
    let next = match reader.try_lock_shared() {
        Ok(()) => runtime.block_on(source.refresh(inventory.cycle)),
        Err(TryLockError::WouldBlock) => Source::new(source.instance, inventory.cycle),
        Err(error) => panic!("fixture lease failed: {error}"),
    };
    inventory.sources.insert(slot.into(), next);
    inventory.report().unwrap()
}

fn serve_slot(root: &Path, slot: &str, replies: Vec<(String, String)>) -> thread::JoinHandle<()> {
    let lock = root.join(slot);
    serve_checked(&root.join(format!("{slot}.sock")), replies, move || {
        // The client is awaiting this exact HTTP response. A separate open
        // must conflict with the reader, and a second reader must succeed.
        let contender = File::open(&lock).unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        contender.try_lock_shared().unwrap();
    })
}

#[test]
fn busy_slot_discards_warm_rows_and_forces_a_new_snapshot() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let runtime = runtime();
    let mut inventory = Inventory::default();
    add_slot(&mut inventory, root, "selected");
    let source = inventory.sources.get_mut("selected").unwrap();
    source.last_snapshot = Some(Instant::now());
    source.since = 1;
    source.snapshot = Some(inventory_runtime::Snapshot {
        socket: (1, 2, 3, 4),
        rows: vec![row(inspect(&"a".repeat(64))), row(inspect(&"b".repeat(64)))],
    });
    let before = inventory.report().unwrap();
    assert_eq!(before.workloads.len(), 2);
    assert!(before.workloads.iter().all(|row| row.incarnation.is_some()));

    let _writer = pause(root, "selected");
    let offline = poll(&runtime, &mut inventory, root, "selected");
    assert_eq!(offline.endpoints["selected"], "offline");
    assert_eq!(offline.workloads.len(), 1);
    assert_eq!(offline.workloads[0].reason, "runtime_offline");
    assert!(offline.workloads[0].incarnation.is_none());
    let source = &inventory.sources["selected"];
    assert!(source.snapshot.is_none() && source.last_snapshot.is_none());
    assert_eq!(source.since, 0);
    assert_eq!(source.epoch, inventory.cycle);
}

#[test]
fn in_flight_queries_exclude_a_writer_and_other_slots_progress_during_pause() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let runtime = runtime();
    let mut inventory = Inventory::default();
    add_slot(&mut inventory, root, "selected");
    add_slot(&mut inventory, root, "other");
    let snapshot = || responses(Runtime::Podman, &"a".repeat(64));
    let mut replies = snapshot();
    replies.push(("/v1.41/events?".into(), r#"{"status":"start"}"#.into()));
    replies.extend(snapshot());
    replies.extend(snapshot());
    let selected = serve_slot(root, "selected", replies);
    let writer = pause(root, "selected");
    let cold = poll(&runtime, &mut inventory, root, "selected");
    assert_eq!(cold.endpoints["selected"], "offline");
    drop(writer);

    let original = poll(&runtime, &mut inventory, root, "selected");
    let selected_row = |report: &Report| {
        let row = report
            .workloads
            .iter()
            .find(|row| row.instance == "selected")
            .unwrap();
        (row.target.id.clone(), row.incarnation.clone())
    };
    let (target, incarnation) = selected_row(&original);
    assert!(incarnation.is_some());
    inventory.sources.get_mut("selected").unwrap().since = 1;
    let warm = poll(&runtime, &mut inventory, root, "selected");
    assert_eq!(original.revision, warm.revision);

    let writer = pause(root, "selected");
    let paused = poll(&runtime, &mut inventory, root, "selected");
    assert_eq!(selected_row(&paused), (target.clone(), None));
    let other = serve_slot(root, "other", snapshot());
    let independent = poll(&runtime, &mut inventory, root, "other");
    other.join().unwrap();
    assert_eq!(independent.endpoints["selected"], "offline");
    assert_eq!(independent.endpoints["other"], "online");
    drop(writer);

    // The next expected request is /version, never a cached events poll.
    let resumed = poll(&runtime, &mut inventory, root, "selected");
    selected.join().unwrap();
    let (current, renewed) = selected_row(&resumed);
    assert_eq!(current, target);
    assert!(renewed.is_some() && renewed != incarnation);
}
