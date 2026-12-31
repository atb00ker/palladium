mod installed_peer;
mod quiesce;

use std::io::{BufRead, BufReader};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::thread;

use super::*;
use serde_json::{Value, json};

fn entry() -> Value {
    json!({
        "id":"a","runtime":"docker","owner_uid":1001,"socket":"/run/user/1001/docker.sock",
        "bindings":[{"deployment":"worker","container_id":"a".repeat(64)}]
    })
}

fn config(instance: Value) -> Config {
    Config::parse(&serde_json::to_vec(&json!({"version":1,"instances":[instance]})).unwrap())
        .unwrap()
}

fn inspect(id: &str) -> Value {
    json!({
        "Id": id, "Name":"/worker", "Image":"sha256:example",
        "Config":{"Env":["NEVER_REPORT"],"Labels":{
            "com.docker.compose.project":"office","com.docker.compose.service":"sync",
            "com.docker.compose.container-number":"1","com.docker.compose.oneoff":"False",
            "private":"NEVER_REPORT"
        }},
        "State":{"Status":"running","StartedAt":"2026-01-01T00:00:00Z","Pid":42},
        "HostConfig":{"NetworkMode":"bridge"},
        "NetworkSettings":{"SandboxID":"ns1","Networks":{"bridge":{"IPAddress":"10.1.1.1"}}}
    })
}

fn row(value: Value) -> Observation {
    let id = value["Id"].as_str().unwrap().to_owned();
    runtime::decode(&serde_json::to_vec(&value).unwrap(), &id).unwrap()
}

#[test]
fn config_rejects_remote_duplicate_and_cross_user_endpoints() {
    for socket in [
        "tcp://localhost:2375",
        "/run/user/1002/docker.sock",
        "/run/user/1001/../docker.sock",
        "/run/docker.sock",
    ] {
        let mut candidate = entry();
        candidate["socket"] = socket.into();
        let data = json!({"version":1,"instances":[candidate]}).to_string();
        assert!(Config::parse(data.as_bytes()).is_err());
    }
    let valid = entry();
    let mut second = valid.clone();
    second["id"] = "b".into();
    let data = json!({"version":1,"instances":[valid,second]}).to_string();
    assert!(Config::parse(data.as_bytes()).is_err());
}

#[test]
fn scope_separates_same_name_users_engines_and_instances() {
    let records = [row(inspect(&"a".repeat(64)))];
    let mut ids = BTreeSet::new();
    let mut incarnations = BTreeSet::new();
    for (instance, engine, uid) in [
        ("a", "docker", 1001),
        ("b", "docker", 1001),
        ("a", "docker", 1002),
        ("a", "podman", 1001),
    ] {
        let mut entry = entry();
        entry["id"] = instance.into();
        entry["runtime"] = engine.into();
        entry["owner_uid"] = uid.into();
        entry["socket"] = format!("/run/user/{uid}/engine.sock").into();
        let workloads = config(entry).instances[0]
            .reconcile(Some(&records), 0)
            .unwrap();
        assert!(ids.insert(workloads[0].target.id.clone()));
        assert!(incarnations.insert(workloads[0].incarnation.clone().unwrap()));
    }
}

#[test]
fn standalone_tracks_rename_and_rejects_reuse() {
    let instance = &config(entry()).instances[0];
    let original = inspect(&"a".repeat(64));
    let before = instance
        .reconcile(Some(&[row(original.clone())]), 0)
        .unwrap();
    let mut renamed = original.clone();
    renamed["Name"] = "/new".into();
    let rows = instance.reconcile(Some(&[row(renamed)]), 0).unwrap();
    assert_eq!(before[0].target.id, rows[0].target.id);
    assert_eq!(before[0].incarnation, rows[0].incarnation);
    assert_eq!(rows[0].display_name, "new");
    for (pointer, value) in [
        ("/State/StartedAt", "later"),
        ("/NetworkSettings/SandboxID", "ns2"),
        ("/NetworkSettings/Networks/bridge/IPAddress", "10.1.1.2"),
        ("/Image", "sha256:new"),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).unwrap() = value.into();
        let rows = instance.reconcile(Some(&[row(changed)]), 0).unwrap();
        assert_eq!(before[0].target.id, rows[0].target.id);
        assert_ne!(before[0].incarnation, rows[0].incarnation);
    }
    let other = inspect(&"b".repeat(64));
    let rows = instance.reconcile(Some(&[row(other)]), 0).unwrap();
    assert_eq!(rows[0].reason, "missing_container");
    assert_eq!(rows[1].reason, "unbound");
    assert_ne!(rows[0].target.id, rows[1].target.id);
}

#[test]
fn compose_replacement_requires_a_new_pin_and_unique_slot() {
    let mut config_entry = entry();
    config_entry["bindings"][0]["compose"] =
        json!({"project":"office","service":"sync","replica":1});
    let instance = &config(config_entry.clone()).instances[0];
    let records = [row(inspect(&"a".repeat(64))), row(inspect(&"b".repeat(64)))];
    let before = instance.reconcile(Some(&records[..1]), 0).unwrap();
    for set in [&records[..], &records[1..]] {
        let rows = instance.reconcile(Some(set), 0).unwrap();
        assert_eq!(rows[0].reason, "repair_binding");
        assert!(rows[0].incarnation.is_none());
        assert!(rows[1..].iter().all(|row| row.reason == "unbound"));
    }
    config_entry["bindings"][0]["container_id"] = "b".repeat(64).into();
    let after = config(config_entry).instances[0]
        .reconcile(Some(&records[1..]), 0)
        .unwrap();
    assert_eq!(before[0].target.id, after[0].target.id);
    assert_ne!(before[0].incarnation, after[0].incarnation);
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

pub(super) fn mock_config(socket: &Path, kind: Runtime) -> Config {
    let mut config = config(entry());
    let instance = &mut config.instances[0];
    instance.socket = socket.to_owned();
    instance.owner_uid = rustix::process::geteuid().as_raw();
    instance.runtime = kind;
    config
}

fn serve(socket: &Path, replies: Vec<(String, String)>) -> thread::JoinHandle<()> {
    serve_checked(socket, replies, || {})
}

pub(super) fn serve_checked(
    socket: &Path,
    replies: Vec<(String, String)>,
    before_reply: impl Fn() + Send + 'static,
) -> thread::JoinHandle<()> {
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    thread::spawn(move || {
        for (prefix, body) in replies {
            let start = Instant::now();
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(start.elapsed() < Duration::from_secs(3), "missing {prefix}");
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("unexpected socket error {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with(&format!("GET {prefix}")), "{line}");
            assert!(line.ends_with(" HTTP/1.1\r\n"));
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            before_reply();
            // Queue the terminating chunk with the body. A bounded client can
            // close immediately after receiving the oversized body.
            let reply = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                body.len(),
                body
            );
            socket.write_all(reply.as_bytes()).unwrap();
        }
    })
}

pub(super) fn responses(kind: Runtime, id: &str) -> Vec<(String, String)> {
    let (version, engine) = match kind {
        Runtime::Docker => ("v1.44", "Engine"),
        Runtime::Podman => ("v1.41", "Podman Engine"),
    };
    vec![
        (
            "/version".into(),
            json!({"Components":[{"Name":engine}]}).to_string(),
        ),
        (
            format!("/{version}/containers/json?all=1"),
            json!([{"Id":id,"Command":"NEVER_REPORT"}]).to_string(),
        ),
        (
            format!("/{version}/containers/{id}/json"),
            inspect(id).to_string(),
        ),
    ]
}

#[test]
fn hints_trigger_authoritative_snapshots_and_disconnect_removes_incarnations() {
    for kind in [Runtime::Podman, Runtime::Docker] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("runtime");
        let id = "a".repeat(64);
        let mut replies = responses(kind, &id);
        let events = if kind == Runtime::Podman {
            "/v1.41/events?"
        } else {
            "/v1.44/events?"
        };
        replies.push((
            events.into(),
            json!({"status":"destroy","id":id}).to_string(),
        ));
        replies.extend(responses(kind, &id));
        let handle = serve(&path, replies);
        let config = mock_config(&path, kind);
        let mut inventory = Inventory::default();
        let runtime = runtime();
        runtime.block_on(inventory.refresh(config.clone())).unwrap();
        let before = inventory.report().unwrap();
        let wire = serde_json::to_string(&before).unwrap();
        for secret in ["NEVER_REPORT", "10.1.1.1", "sha256:example", "office", &id] {
            assert!(!wire.contains(secret));
        }
        assert_eq!(before.workloads[0].reason, "first_packet_unverified");
        inventory.sources.get_mut("a").unwrap().since = 1;
        runtime.block_on(inventory.refresh(config.clone())).unwrap();
        handle.join().unwrap();
        assert_eq!(
            wire,
            serde_json::to_string(&inventory.report().unwrap()).unwrap()
        );
        runtime.block_on(inventory.refresh(config)).unwrap();
        let offline = inventory.report().unwrap();
        assert_eq!(offline.endpoints["a"], "offline");
        assert_eq!(offline.workloads[0].reason, "runtime_offline");
        assert!(offline.workloads[0].incarnation.is_none());
    }
}

#[test]
fn unexpected_owner_and_symlink_are_refused() {
    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join("runtime");
    let _listener = UnixListener::bind(&socket).unwrap();
    let mut config = mock_config(&socket, Runtime::Docker);
    let entry = &mut config.instances[0];
    assert!(endpoint::Endpoint::pin(entry).is_ok());
    entry.owner_uid ^= 1;
    assert!(endpoint::Endpoint::pin(entry).is_err());
    entry.owner_uid ^= 1;
    entry.socket = temp.path().join("link");
    symlink(socket, &entry.socket).unwrap();
    assert!(endpoint::Endpoint::pin(entry).is_err());
}

#[test]
fn invalid_summary_and_untrusted_inspection_are_not_published() {
    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join("runtime");
    let mut replies = responses(Runtime::Docker, "../bad");
    replies.pop();
    let server = serve(&socket, replies);
    let config = mock_config(&socket, Runtime::Docker);
    assert!(
        runtime()
            .block_on(runtime::snapshot(&config.instances[0]))
            .is_err()
    );
    server.join().unwrap();
    let id = "e".repeat(64);
    let mut forged = inspect(&id);
    forged["Name"] = "worker\nother".into();
    assert!(runtime::decode(&serde_json::to_vec(&forged).unwrap(), &id).is_err());
    assert!(runtime::decode(&serde_json::to_vec(&inspect(&id)).unwrap(), &"f".repeat(64)).is_err());
}

#[test]
fn unrelated_binding_edit_cannot_reuse_a_pre_outage_incarnation() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let id = "a".repeat(64);
    // Keep the listener, peer and inspection identical across the failed snapshot.
    let mut replies = responses(Runtime::Docker, &id);
    replies.push(("/version".into(), "{}".into()));
    replies.extend(responses(Runtime::Docker, &id));
    replies.extend(responses(Runtime::Docker, &id));
    let handle = serve(&socket, replies);
    let config = mock_config(&socket, Runtime::Docker);
    let mut inventory = Inventory::default();
    let runtime = runtime();
    runtime.block_on(inventory.refresh(config.clone())).unwrap();
    let original = &inventory.report().unwrap().workloads[0];
    assert!(original.incarnation.is_some());

    inventory.sources.get_mut("a").unwrap().last_snapshot = Some(Instant::now() - PERIOD);
    runtime.block_on(inventory.refresh(config.clone())).unwrap();
    let offline = inventory.report().unwrap();
    assert_eq!(offline.endpoints["a"], "offline");
    assert!(offline.workloads[0].incarnation.is_none());

    let mut edited = config.clone();
    let bindings = &mut edited.instances[0].bindings;
    let mut sibling = bindings[0].clone();
    sibling.deployment = "other".into();
    sibling.container_id = "b".repeat(64);
    bindings.push(sibling);
    runtime.block_on(inventory.refresh(edited)).unwrap();
    let recovered = inventory.report().unwrap();
    let current = recovered
        .workloads
        .iter()
        .find(|row| row.target.id == original.target.id)
        .unwrap();
    assert!(current.incarnation.is_some());
    assert_ne!(original.incarnation, current.incarnation);

    runtime.block_on(inventory.refresh(config)).unwrap();
    assert_eq!(
        inventory.report().unwrap().workloads[0].incarnation,
        current.incarnation
    );
    handle.join().unwrap();
}

#[test]
fn returning_to_a_previous_engine_scope_starts_a_fresh_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let id = "a".repeat(64);
    let mut replies = responses(Runtime::Docker, &id);
    replies.extend(responses(Runtime::Podman, &id));
    replies.extend(responses(Runtime::Docker, &id));
    let handle = serve(&socket, replies);
    let mut inventory = Inventory::default();
    let runtime = runtime();
    let mut observe = |kind| {
        runtime
            .block_on(inventory.refresh(mock_config(&socket, kind)))
            .unwrap();
        let row = inventory.report().unwrap().workloads.remove(0);
        (row.target.id, row.incarnation.unwrap())
    };
    let original = observe(Runtime::Docker);
    let other = observe(Runtime::Podman);
    let restored = observe(Runtime::Docker);
    assert_ne!(original.0, other.0);
    assert_ne!(original.1, other.1);
    assert_eq!(original.0, restored.0);
    assert_ne!(original.1, restored.1);
    handle.join().unwrap();
}

#[test]
fn periodic_snapshot_without_events_reconciles_stops() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let id = "a".repeat(64);
    let mut replies = responses(Runtime::Docker, &id);
    replies.extend(responses(Runtime::Docker, &id));
    let mut stopped = inspect(&id);
    stopped["State"]["Status"] = "exited".into();
    stopped["State"]["Pid"] = 0.into();
    replies.last_mut().unwrap().1 = stopped.to_string();
    let handle = serve(&socket, replies);
    let config = mock_config(&socket, Runtime::Docker);
    let mut inventory = Inventory::default();
    let runtime = runtime();
    runtime.block_on(inventory.refresh(config.clone())).unwrap();
    let current = inventory.report().unwrap();
    inventory.sources.get_mut("a").unwrap().last_snapshot = Some(Instant::now() - PERIOD);
    runtime.block_on(inventory.refresh(config)).unwrap();
    let next = inventory.report().unwrap();
    assert_eq!(next.workloads[0].reason, "container_stopped");
    assert_ne!(current.revision, next.revision);
    assert_eq!(current.workloads[0].target.id, next.workloads[0].target.id);
    handle.join().unwrap();
}

#[test]
fn replacing_a_socket_with_an_empty_runtime_clears_the_old_binding() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let id = "a".repeat(64);
    let handle = serve(&socket, responses(Runtime::Podman, &id));
    let config = mock_config(&socket, Runtime::Podman);
    let runtime = runtime();
    let mut inventory = Inventory::default();
    runtime.block_on(inventory.refresh(config.clone())).unwrap();
    handle.join().unwrap();
    std::fs::rename(&socket, dir.path().join("old")).unwrap();
    let mut empty = responses(Runtime::Podman, &id);
    empty.pop();
    empty[1].1 = "[]".into();
    let handle = serve(&socket, empty);
    runtime.block_on(inventory.refresh(config)).unwrap();
    assert_eq!(
        inventory.report().unwrap().workloads[0].reason,
        "missing_container"
    );
    handle.join().unwrap();
}

#[test]
fn oversized_chunked_reply_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("socket");
    let handle = serve(&socket, vec![("/version".into(), "X".repeat(600))]);
    let config = mock_config(&socket, Runtime::Docker);
    let endpoint = endpoint::Endpoint::pin(&config.instances[0]).unwrap();
    let error = runtime()
        .block_on(endpoint.get("/version", 512))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(
        error.get_ref().map(ToString::to_string).as_deref(),
        Some("length limit exceeded")
    );
    handle.join().unwrap();
}

#[test]
fn stopped_verification_requires_exact_target_id_and_unambiguous_binding() {
    let original = "a".repeat(64);
    let sibling = "b".repeat(64);
    let mut setup = entry();
    setup["bindings"][0]["compose"] = json!({"project": "office", "service": "sync", "replica": 1});
    let instance = &config(setup).instances[0];
    let mut stopped = inspect(&original);
    stopped["State"]["Status"] = "exited".into();
    stopped["State"]["Pid"] = 0.into();
    let rows = [row(stopped.clone())];
    let target = &instance.reconcile(Some(&rows), 0).unwrap()[0].target.id;
    assert!(instance.verifies_stopped(target, &original, &rows).unwrap());
    assert!(!instance.verifies_stopped(target, &sibling, &rows).unwrap());
    assert!(
        !instance
            .verifies_stopped(&sibling, &original, &rows)
            .unwrap()
    );
    assert!(
        !instance
            .verifies_stopped(
                target,
                &original,
                &[row(stopped.clone()), row(inspect(&sibling))]
            )
            .unwrap()
    );
    for state in ["dead", "paused", "restarting", "removing"] {
        stopped["State"]["Status"] = state.into();
        assert!(
            !instance
                .verifies_stopped(target, &original, &[row(stopped.clone())])
                .unwrap()
        );
    }
    stopped["State"]["Status"] = "exited".into();
    stopped["State"]["Pid"] = 42.into();
    assert!(
        !instance
            .verifies_stopped(target, &original, &[row(stopped)])
            .unwrap()
    );
}

#[test]
fn rootful_podman_projection_requires_explicit_stopped_inspection() {
    let id = "a".repeat(64);
    let mut setup = entry();
    setup["runtime"] = json!("podman");
    setup["owner_uid"] = json!(0);
    setup["socket"] = json!("/run/podman/podman.sock");
    let instance = &config(setup).instances[0];
    let target = instance
        .target_id(instance.bindings[0].target_key())
        .unwrap();
    for (status, pid, reason) in [
        ("paused", 42, "repair_binding"),
        ("dead", 0, "repair_binding"),
        ("restarting", 42, "repair_binding"),
        ("removing", 0, "repair_binding"),
        ("created", 42, "repair_binding"),
        ("exited", 42, "repair_binding"),
        ("created", 0, "container_stopped"),
        ("exited", 0, "container_stopped"),
        ("stopped", 0, "container_stopped"),
        ("configured", 0, "container_stopped"),
        ("running", 42, "first_packet_unverified"),
    ] {
        let mut record = inspect(&id);
        record["State"]["Status"] = json!(status);
        record["State"]["Pid"] = json!(pid);
        let observed = [row(record)];
        let workloads = instance.reconcile(Some(&observed), 0).unwrap();
        assert_eq!(
            workloads.len(),
            1,
            "duplicate row for {status} with PID {pid}"
        );
        let workload = &workloads[0];
        let running = reason == "first_packet_unverified";
        assert_eq!(workload.target.id, target);
        assert_eq!(workload.reason, reason, "{status} with PID {pid}");
        assert_eq!(workload.incarnation.is_some(), running);
        assert_eq!(
            workload.coverage,
            if running { "unsupported" } else { "offline" }
        );
        assert_eq!(
            instance.verifies_stopped(&target, &id, &observed).unwrap(),
            reason == "container_stopped"
        );
    }

    let mut sibling = inspect(&"b".repeat(64));
    sibling["State"]["Status"] = json!("paused");
    let workloads = instance.reconcile(Some(&[row(sibling)]), 0).unwrap();
    assert_eq!(workloads.len(), 2);
    assert_eq!(workloads[0].target.id, target);
    assert_eq!(workloads[0].reason, "missing_container");
    assert_eq!(workloads[1].reason, "unbound");
    assert_ne!(workloads[1].target.id, target);
    assert!(workloads.iter().all(|row| row.incarnation.is_none()));

    let offline = instance.reconcile(None, 0).unwrap();
    assert_eq!(offline.len(), 1);
    assert_eq!(offline[0].target.id, target);
    assert_eq!(offline[0].reason, "runtime_offline");
    assert!(offline[0].incarnation.is_none());
}

#[test]
fn stopped_verification_rejects_rewritten_socket_spelling() {
    let original = config(entry()).instances.remove(0);
    let mut rewritten = original.clone();
    rewritten.socket = "/run/user/1001//docker.sock".into();
    assert!(original == rewritten);
    assert!(!original.same_configuration(&rewritten));
    let binding = &original.bindings[0];
    assert_ne!(
        original.target_id(binding.target_key()).unwrap(),
        rewritten.target_id(binding.target_key()).unwrap()
    );
}

#[test]
fn explicit_rootful_scope_requires_the_named_engine_owner_and_literal_socket() {
    for (name, engine, socket) in [
        ("docker", Runtime::Docker, "/run/docker.sock"),
        ("podman", Runtime::Podman, "/run/podman/podman.sock"),
    ] {
        let mut valid = entry();
        valid["runtime"] = name.into();
        valid["socket"] = socket.into();
        valid["owner_uid"] = 0.into();
        let original = "a".repeat(64);
        let mut stopped = inspect(&original);
        stopped["State"]["Status"] = json!("created");
        stopped["State"]["Pid"] = json!(0);
        let rows = [row(stopped)];
        let target = config(valid.clone()).instances[0]
            .reconcile(Some(&rows), 0)
            .unwrap()
            .remove(0)
            .target
            .id;
        let args = [
            "--verify-rootful-stopped-binding",
            name,
            "a",
            &target,
            &original,
        ]
        .map(std::ffi::OsString::from);
        let Mode::VerifyStopped(binding) = crate::mode(&args).unwrap() else {
            panic!()
        };
        assert!(binding.scope == Scope::Rootful(engine));
        let instance = binding.select(config(valid.clone())).unwrap();
        assert!(
            instance
                .verifies_stopped(binding.target, binding.container, &rows)
                .unwrap()
        );
        for (field, value) in [
            (
                "runtime",
                json!(if engine == Runtime::Docker {
                    "podman"
                } else {
                    "docker"
                }),
            ),
            ("id", json!("different")),
            ("socket", json!(socket.replace("/run/", "/run//"))),
            ("socket", json!(socket.replace("/run/", "/run/./"))),
            ("socket", json!("/run/custom.sock")),
        ] {
            let mut other = valid.clone();
            other[field] = value;
            assert!(binding.select(config(other)).is_err());
        }
        let mut rootless = valid.clone();
        rootless["owner_uid"] = json!(1001);
        rootless["socket"] = json!("/run/user/1001/engine.sock");
        assert!(binding.select(config(rootless.clone())).is_err());
        let generic =
            ["--verify-stopped-binding", "a", &target, &original].map(std::ffi::OsString::from);
        let Mode::VerifyStopped(generic) = crate::mode(&generic).unwrap() else {
            panic!()
        };
        assert!(generic.scope == Scope::Configured);
        assert!(generic.select(config(rootless)).is_ok());
    }
}

#[test]
fn rootless_scope_requires_exact_owner_engine_and_socket() {
    let original = "a".repeat(64);
    let mut stopped = inspect(&original);
    stopped["State"]["Status"] = json!("exited");
    stopped["State"]["Pid"] = json!(0);
    let rows = [row(stopped)];
    for (name, socket) in [
        ("docker", "/run/user/1001/docker.sock"),
        ("podman", "/run/user/1001/podman/podman.sock"),
    ] {
        let mut valid = entry();
        valid["runtime"] = name.into();
        valid["socket"] = socket.into();
        let target = config(valid.clone()).instances[0]
            .reconcile(Some(&rows), 0)
            .unwrap()
            .remove(0)
            .target
            .id;
        let args = [
            "--verify-rootless-stopped-binding",
            name,
            "1001",
            "a",
            &target,
            &original,
        ]
        .map(std::ffi::OsString::from);
        let Mode::VerifyStopped(binding) = crate::mode(&args).unwrap() else {
            panic!()
        };
        let instance = binding.select(config(valid.clone())).unwrap();
        assert!(
            instance
                .verifies_stopped(binding.target, binding.container, &rows)
                .unwrap()
        );
        for (engine, owner, socket) in [
            (name, 1002, socket.replace("1001", "1002")),
            (name, 1001, "/run/user/1001/custom.sock".into()),
            (name, 1001, socket.replace("1001/", "1001//")),
            (
                if name == "docker" { "podman" } else { "docker" },
                1001,
                socket.into(),
            ),
            (name, 0, "/run/custom.sock".into()),
        ] {
            let mut other = valid.clone();
            other["runtime"] = engine.into();
            other["owner_uid"] = owner.into();
            other["socket"] = socket.into();
            assert!(binding.select(config(other)).is_err());
        }
    }
}

#[test]
fn rootless_image_repository_mode_pins_engine_owner_and_target() {
    let target = "a".repeat(64);
    let container = "b".repeat(64);
    for (name, runtime) in [("docker", Runtime::Docker), ("podman", Runtime::Podman)] {
        let args = [
            "--verify-rootless-image-repository",
            name,
            "1001",
            "a",
            &target,
            &container,
        ]
        .map(std::ffi::OsString::from);
        let Mode::ImageRepository(request) = crate::mode(&args).unwrap() else {
            panic!()
        };
        assert!(request.scope == Scope::Rootless(runtime, 1001));
        assert_eq!(request.instance, "a");
        assert_eq!(request.target, Some(target.as_str()));
        assert_eq!(request.container, container);
    }
}

#[test]
fn verification_mode_rejects_missing_extra_and_unknown_engine_options() {
    for args in [
        "--verify-rootful-stopped-binding a target id",
        "--verify-rootful-stopped-binding custom a target id",
        "--verify-rootful-stopped-binding Docker a target id",
        "--verify-rootful-stopped-binding podman a target id extra",
        "--verify-rootless-stopped-binding docker a target id",
        "--verify-rootless-stopped-binding docker owner a target id",
        "--verify-rootless-stopped-binding custom 1001 a target id",
        "--verify-rootless-stopped-binding podman 1001 a target id extra",
        "--verify-rootless-image-repository docker 1001 a id",
        "--verify-rootless-image-repository docker owner a target id",
        "--verify-rootless-image-repository custom 1001 a target id",
        "--verify-rootless-image-repository podman 1001 a target id extra",
        "--verify-stopped-binding docker a target id",
        "--verify-rootful-podman-running-binding extra",
    ] {
        let args = args
            .split_ascii_whitespace()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        assert!(crate::mode(&args).is_err());
    }
}

#[test]
fn running_preflight_checks_the_pinned_socket_and_exact_binding() {
    let mode = ["--verify-rootful-podman-running-binding"].map(std::ffi::OsString::from);
    assert!(matches!(crate::mode(&mode), Ok(Mode::VerifyRunningPodman)));
    let id = "a".repeat(64);
    let image = "b".repeat(64);
    for changed in [
        None,
        Some(("/Id", json!("c".repeat(64)))),
        Some(("/Image", json!("c".repeat(64)))),
        Some(("/State/Pid", json!(44))),
        Some(("/State/StartedAt", json!("2026-01-02T00:00:00Z"))),
        Some(("/State/Status", json!("exited"))),
        Some(("/State/Running", json!(false))),
        Some(("/State/Paused", json!(true))),
        Some(("/State/Dead", json!(true))),
        Some(("/State/Restarting", json!(true))),
        Some(("/State/Restarting", Value::Null)),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("socket");
        let config = mock_config(&socket, Runtime::Podman);
        let instance = &config.instances[0];
        let target = instance
            .target_id(instance.bindings[0].target_key())
            .unwrap();
        let mut record = inspect(&id);
        record["Image"] = json!(format!("sha256:{image}"));
        record["State"]["Running"] = json!(true);
        for flag in ["Paused", "Dead", "Restarting"] {
            record["State"][flag] = json!(false);
        }
        let accepted = changed.is_none();
        if let Some((pointer, replacement)) = changed {
            *record.pointer_mut(pointer).unwrap() = replacement;
        }
        let mut replies = responses(Runtime::Podman, &id);
        replies[2].1 = record.to_string();
        let server = serve(&socket, replies);
        let pinned = endpoint::Endpoint::pin(instance).unwrap();
        let (device, inode, _, _) = pinned.identity().unwrap();
        let mut request = json!({
            "instance": "a", "target": target, "container": id, "image": image,
            "pid": 42, "started_at": "2026-01-01T00:00:00Z", "socket": [device, inode],
        });
        let parse = |value: &Value| RunningBinding::read(value.to_string().as_bytes()).unwrap();

        let mut wrong_socket = parse(&request);
        wrong_socket.socket[1] = inode ^ 1;
        assert_eq!(
            runtime()
                .block_on(runtime::snapshot_running(instance, &wrong_socket))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotConnected
        );

        let binding = parse(&request);
        let snapshot = runtime().block_on(runtime::snapshot_running(instance, &binding));
        server.join().unwrap();
        assert_eq!(snapshot.is_ok(), accepted);
        if let Ok(snapshot) = snapshot {
            assert!(binding.matches(instance, &snapshot).unwrap());
            let mut unbound = instance.clone();
            unbound.bindings.clear();
            assert!(!binding.matches(&unbound, &snapshot).unwrap());
            request["target"] = json!("d".repeat(64));
            assert!(!parse(&request).matches(instance, &snapshot).unwrap());
        }
    }
}

#[test]
fn strict_preflight_refuses_world_writable_sockets() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    let config = mock_config(&socket, Runtime::Podman);
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).unwrap();
    let pinned = endpoint::Endpoint::pin(&config.instances[0]).unwrap();
    assert_eq!(
        pinned.identity().unwrap(),
        pinned
            .identity_for(Scope::Rootful(Runtime::Podman))
            .unwrap()
    );
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        pinned
            .identity_for(Scope::Rootful(Runtime::Podman))
            .is_err()
    );
    assert!(
        pinned
            .identity_for(Scope::Rootless(
                Runtime::Podman,
                config.instances[0].owner_uid
            ))
            .is_err()
    );
    assert!(pinned.identity().is_ok());
}

#[test]
fn strict_preflight_refuses_mismatched_or_ambiguous_engines() {
    for (engine, other) in [
        (Runtime::Docker, Runtime::Podman),
        (Runtime::Podman, Runtime::Docker),
    ] {
        let wrong = responses(other, &"a".repeat(64)).remove(0).1;
        let ambiguous =
            json!({"Components":[{"Name":"Engine"},{"Name":"Podman Engine"}]}).to_string();
        for scope in [Scope::Rootful(engine), Scope::Rootless(engine, 1001)] {
            for body in [&wrong, &ambiguous] {
                let temp = tempfile::tempdir().unwrap();
                let socket = temp.path().join("socket");
                let server = serve(&socket, vec![("/version".into(), body.clone())]);
                let config = mock_config(&socket, engine);
                let result = runtime().block_on(runtime::snapshot_in(&config.instances[0], scope));
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidData);
                server.join().unwrap();
            }
        }
    }
}

#[test]
fn explicit_scope_accepts_one_expected_engine_among_non_engine_components() {
    for engine in [Runtime::Docker, Runtime::Podman] {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("socket");
        let mut replies = responses(engine, &"a".repeat(64));
        let mut version: Value = serde_json::from_str(&replies[0].1).unwrap();
        version["Components"]
            .as_array_mut()
            .unwrap()
            .push(json!({"Name":"containerd"}));
        replies[0].1 = version.to_string();
        let server = serve(&socket, replies);
        let config = mock_config(&socket, engine);
        let snapshot = runtime()
            .block_on(runtime::snapshot_in(
                &config.instances[0],
                Scope::Rootful(engine),
            ))
            .unwrap();
        assert_eq!(snapshot.rows.len(), 1);
        server.join().unwrap();
    }
}
