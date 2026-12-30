use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;

use crate::inventory::fixture_pause::Pause;
use crate::inventory::tests::{mock_config, responses, runtime, serve_checked};
use crate::inventory::{Inventory, Runtime};

fn private_file(path: &Path) -> File {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}

fn publish(root: &Path, owner: u32, generation: u64) {
    let staging = root.join("generation.new");
    writeln!(private_file(&staging), "{generation}").unwrap();
    fs::rename(staging, root.join(format!("{owner}.generation"))).unwrap();
}

#[test]
fn installed_lease_rejects_missing_or_replaced_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let owner = 1201;
    let controller = rustix::process::geteuid().as_raw();
    let lock = root.join("1201.lock");
    private_file(&lock);
    let mut pause = Pause::open(root, owner, controller).unwrap();
    assert!(pause.cycle().blocked());
    publish(root, owner, 1);
    let ready = pause.cycle();
    assert!(!ready.blocked() && ready.changed);
    let mut instance = mock_config(Path::new("/unused"), Runtime::Podman)
        .instances
        .remove(0);
    instance.owner_uid = owner;
    assert!(ready.includes(&instance));
    instance.runtime = Runtime::Docker;
    assert!(!ready.includes(&instance));
    instance.runtime = Runtime::Podman;
    instance.owner_uid += 1;
    assert!(!ready.includes(&instance));
    assert!(!pause.cycle().changed);
    drop(ready);
    let held = File::open(&lock).unwrap();
    held.try_lock().unwrap();
    publish(root, owner, 2);
    assert!(pause.cycle().blocked());
    drop(held);
    assert!(pause.cycle().changed);
    publish(root, owner, 1);
    assert!(pause.cycle().blocked());
    publish(root, owner, 3);
    fs::rename(&lock, root.join("retired")).unwrap();
    symlink("retired", &lock).unwrap();
    assert!(pause.cycle().blocked());
    fs::remove_file(&lock).unwrap();
    private_file(&lock);
    assert!(pause.cycle().blocked());
}

#[test]
#[ignore = "requires an unprivileged user and local Unix socket support"]
fn installed_refresh_covers_aliases_after_missed_pause() {
    let owner = rustix::process::geteuid().as_raw();
    assert_ne!(
        owner, 0,
        "Use an unprivileged user for the fake Podman peers"
    );
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let lock = root.join(format!("{owner}.lock"));
    private_file(&lock);
    publish(root, owner, 1);
    let runtime = runtime();
    let mut inventory = Inventory {
        pause: Some(Pause::open(root, owner, owner).unwrap()),
        ..Inventory::default()
    };
    let entries: Vec<_> = ["first", "alias"]
        .into_iter()
        .map(|name| {
            let socket = root.join(format!("{name}.sock"));
            let mut instance = mock_config(&socket, Runtime::Podman).instances.remove(0);
            instance.id = name.into();
            let mut replies = responses(Runtime::Podman, &"a".repeat(64));
            replies.extend(responses(Runtime::Podman, &"a".repeat(64)));
            let lock = lock.clone();
            let server = serve_checked(&socket, replies, move || {
                let writer = File::open(&lock).unwrap();
                assert!(matches!(writer.try_lock(), Err(TryLockError::WouldBlock)));
            });
            (instance, server)
        })
        .collect();
    let mut config = mock_config(Path::new("/unused"), Runtime::Podman);
    config.instances = entries
        .iter()
        .map(|(instance, _)| instance.clone())
        .collect();
    runtime.block_on(inventory.refresh(config.clone())).unwrap();
    let first = inventory.report().unwrap();
    assert_eq!(first.workloads.len(), 2);
    assert!(first.workloads.iter().all(|row| row.incarnation.is_some()));

    // Publish entirely between refresh calls. Neither alias sees contention.
    let writer = File::open(&lock).unwrap();
    writer.try_lock().unwrap();
    publish(root, owner, 2);
    drop(writer);
    runtime.block_on(inventory.refresh(config.clone())).unwrap();
    let fresh = inventory.report().unwrap();
    assert_eq!(fresh.workloads.len(), first.workloads.len());
    for (before, after) in first.workloads.iter().zip(fresh.workloads) {
        assert_eq!(before.target.id, after.target.id);
        assert!(after.incarnation.is_some() && after.incarnation != before.incarnation);
    }
    for (_, server) in entries {
        server.join().unwrap();
    }

    let writer = File::open(&lock).unwrap();
    writer.try_lock().unwrap();
    runtime.block_on(inventory.refresh(config)).unwrap();
    let offline = inventory.report().unwrap();
    assert_eq!(offline.endpoints.len(), 2);
    assert!(offline.endpoints.values().all(|state| *state == "offline"));
    assert!(
        offline
            .workloads
            .iter()
            .all(|row| row.reason == "runtime_offline" && row.incarnation.is_none())
    );
}
