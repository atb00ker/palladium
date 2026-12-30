use super::*;

use std::fs::{self, OpenOptions, TryLockError};
use std::io::BufRead;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::inventory::fixture_exchange::handoff::Release;
use crate::inventory::fixture_exchange::selected;
use crate::inventory::fixture_pause::Pause;
use crate::inventory::tests::{mock_config, responses, serve_checked};
use crate::inventory::{Inventory, Runtime};

fn private(path: &Path) -> File {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}

fn fixture(owner: u32) -> (tempfile::TempDir, Producer, Challenge) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    private(&root.join(format!("{owner}.lock")));
    writeln!(private(&root.join(format!("{owner}.generation"))), "1").unwrap();
    let pause = Pause::open(root, owner, rustix::process::geteuid().as_raw()).unwrap();
    let mut config = mock_config(&root.join("runtime.sock"), Runtime::Podman);
    config.instances[0].owner_uid = owner;
    let request = Challenge {
        version: 1,
        boot: "9bbefa8c-73e3-440e-b459-03b3c023498f".into(),
        watcher: "a2879a36-3c21-4da3-8901-f2ac8d5bb5ed".into(),
        owner,
        sources: selected(&config, owner).unwrap(),
        held: pause.shared_fixture(owner).unwrap().1,
        flushed: 1,
        nonce: [1; 16],
    };
    let producer = Producer {
        boot: request.boot.clone(),
        watcher: request.watcher.clone(),
        owner,
        config,
        config_path: None,
        inventory: Inventory {
            pause: Some(pause),
            ..Inventory::default()
        },
    };
    (directory, producer, request)
}

#[test]
fn rejects_terminal_input_replay_and_substitution_before_resume() {
    let (_directory, _producer, previous) = fixture(1201);
    let release = [2; 16];
    let check = |input: &[u8]| next_challenge(previous.clone(), release, input);
    assert!(check(b"").is_err());
    assert!(check(b"done\n").is_err());
    let mut next = previous.clone();
    next.flushed = 2;
    next.nonce = [3; 16];
    let message = json!({"kind":"resume","request":next});
    let valid = format!("{message}\n");
    assert_eq!(check(valid.as_bytes()).unwrap(), next);
    assert!(check(valid.trim().as_bytes()).is_err());
    for (field, value) in [
        ("nonce", json!(vec![0; 16])),
        ("nonce", json!(release)),
        ("nonce", json!(previous.nonce)),
        ("watcher", json!("different")),
        ("boot", json!("different")),
        ("sources", json!([])),
        ("flushed", json!(1)),
        ("owner", json!(1202)),
        ("extra", json!(true)),
    ] {
        let mut wrong = message.clone();
        wrong["request"][field] = value;
        assert!(check(format!("{wrong}\n").as_bytes()).is_err());
    }
}

#[test]
fn requires_a_replacement_marker_and_exactly_one_step_under_a_new_shared_lease() {
    let (directory, producer, request) = fixture(1201);
    let mut pause = producer.inventory.pause.unwrap();
    let previous = request.held;
    let root = directory.path();
    let path = root.join("1201.generation");
    let _original_marker = File::open(&path).unwrap();
    assert!(!pause.cycle().blocked());
    let check = |pause: &mut Pause| {
        let observed = pause.shared_fixture(1201).unwrap().1;
        pause.resume_cycle(1201, &previous, &observed)
    };
    assert!(check(&mut pause).is_err());
    fs::write(&path, "2\n").unwrap();
    assert!(check(&mut pause).is_err());
    for value in [1, 3, 2] {
        let writer = File::open(root.join("1201.lock")).unwrap();
        writer.try_lock().unwrap();
        writeln!(private(&root.join("next")), "{value}").unwrap();
        fs::rename(root.join("next"), &path).unwrap();
        let next = pause.held(1201).unwrap();
        assert!(pause.resume_cycle(1201, &previous, &next).is_err());
        drop(writer);
        assert_eq!(check(&mut pause).is_ok(), value == 2);
    }
    assert!(check(&mut pause).is_err());
}

fn receive(input: &mut BufReader<UnixStream>) -> Value {
    let mut line = String::new();
    input.read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}

#[test]
#[ignore = "requires an unprivileged user and local Unix socket support"]
fn resumes_one_live_worker_with_two_cold_snapshots() {
    let owner = rustix::process::geteuid().as_raw();
    assert_ne!(owner, 0);
    let (directory, producer, mut request) = fixture(owner);
    let root = directory.path();
    let lock = root.join(format!("{owner}.lock"));
    let writer = File::open(&lock).unwrap();
    let observer = Pause::open(root, owner, owner).unwrap();
    let replies = responses(Runtime::Podman, &"a".repeat(64));
    let server = serve_checked(
        &root.join("runtime.sock"),
        [replies.clone(), replies].concat(),
        move || {
            let other = File::open(&lock).unwrap();
            assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
            other.try_lock_shared().unwrap();
        },
    );
    let (controller, worker) = UnixStream::pair().unwrap();
    for stream in [&controller, &worker] {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let join = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut input = BufReader::new(&worker);
        let deadline = Instant::now() + Duration::from_secs(5);
        let reader = runtime
            .block_on(producer.resume_exchange(&mut input, &worker, deadline, || Ok(())))
            .unwrap();
        let mut done = String::new();
        input.read_line(&mut done).unwrap();
        assert_eq!(done, "done\n");
        drop(reader);
    });
    let mut input = BufReader::new(controller);
    let live = receive(&mut input);
    assert_eq!(live["kind"], "live_ready");
    assert!(matches!(writer.try_lock(), Err(TryLockError::WouldBlock)));
    let release = Release::Release {
        request: request.clone(),
    };
    writeln!(
        input.get_mut(),
        "{}",
        serde_json::to_string(&release).unwrap()
    )
    .unwrap();
    assert_eq!(
        receive(&mut input),
        json!({"kind":"released","echo":request})
    );
    writer.try_lock().unwrap();
    request.nonce = [2; 16];
    writeln!(
        input.get_mut(),
        "{}",
        serde_json::to_string(&request).unwrap()
    )
    .unwrap();
    let offline = receive(&mut input);
    assert_eq!(offline["frame"]["sequence"], 2);
    assert_eq!(
        offline["frame"]["report"]["workloads"][0]["coverage"],
        "offline"
    );
    writeln!(private(&root.join("next")), "2").unwrap();
    fs::rename(root.join("next"), root.join(format!("{owner}.generation"))).unwrap();
    request.held = observer.held(owner).unwrap();
    request.flushed = 2;
    request.nonce = [3; 16];
    writer.unlock().unwrap();
    let resume = Resume::Resume {
        request: request.clone(),
    };
    writeln!(
        input.get_mut(),
        "{}",
        serde_json::to_string(&resume).unwrap()
    )
    .unwrap();
    let resumed = receive(&mut input);
    assert_eq!(resumed["kind"], "resumed");
    assert_eq!(resumed["echo"], json!(request));
    assert_eq!(resumed["frame"]["sequence"], 3);
    assert_eq!(resumed["frame"]["kind"], "snapshot");
    let before = &live["frame"]["report"]["workloads"][0];
    let after = &resumed["frame"]["report"]["workloads"][0];
    assert_eq!(before["target"], after["target"]);
    assert_ne!(before["incarnation"], after["incarnation"]);
    assert!(matches!(writer.try_lock(), Err(TryLockError::WouldBlock)));
    writeln!(input.get_mut(), "done").unwrap();
    join.join().unwrap();
    writer.try_lock().unwrap();
    server.join().unwrap();
}
