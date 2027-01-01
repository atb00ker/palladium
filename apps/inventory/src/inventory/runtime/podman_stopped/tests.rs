use crate::inventory::Reconcile;
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::inventory::config::{Config, Runtime};
use crate::inventory::runtime::MAX_LIST_BYTES;
use crate::inventory::runtime::podman_stopped::{
    binding_matches, verify_native_row, verify_version,
};
use crate::inventory::{Mode, Scope, StoppedBinding};

fn verify_native_list(
    request: &StoppedBinding<'_>,
    config: Config,
    bytes: &[u8],
) -> io::Result<()> {
    let instance = request.select(config)?;
    binding_matches(request, &instance)?;
    verify_native_row(request.container, bytes)
}

const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FIXTURE_CONFIG: &str = "/run/palladium-rootless/native-stopped-binding.json";

fn fixture_config() -> Config {
    assert!(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root());
    let vm = Command::new("/usr/bin/systemd-detect-virt")
        .arg("--vm")
        .output()
        .expect("detect guest virtualization");
    assert!(
        vm.status.success() && vm.stdout == b"qemu\n",
        "Expected a QEMU guest"
    );

    Config::read(Path::new(FIXTURE_CONFIG)).expect("read protected fixture config")
}

fn fixture_request<'a>(approved: &'a Config, target: &'a str) -> StoppedBinding<'a> {
    let [instance] = approved.instances.as_slice() else {
        panic!("Expected one configured fixture instance");
    };
    let [binding] = instance.bindings.as_slice() else {
        panic!("Expected one configured fixture binding");
    };
    assert!(instance.id == "pause-proof" && binding.deployment == "reservation-proof");
    StoppedBinding {
        scope: Scope::Rootless(Runtime::Podman, instance.owner_uid),
        instance: &instance.id,
        target,
        container: &binding.container_id,
    }
}

fn fixture_input() -> Vec<u8> {
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_LIST_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .expect("read private native response");
    assert!(raw.len() <= MAX_LIST_BYTES);
    raw
}

pub(super) fn check_stock_response() {
    let approved = fixture_config();
    let target = configured_target(&approved);
    let expected = fixture_request(&approved, &target);
    let raw = fixture_input();
    assert!(
        verify_native_list(&expected, approved.clone(), &raw).is_ok(),
        "Native response did not match the protected stopped binding"
    );

    let [mut row]: [Value; 1] = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| panic!("Could not copy the verified native row"));
    row["Id"] = json!(if expected.container == ID { OTHER } else { ID });
    let changed = serde_json::to_vec(&[row])
        .unwrap_or_else(|_| panic!("Could not encode the changed native row"));
    assert_eq!(
        verify_native_list(&expected, approved.clone(), &changed)
            .expect_err("Accepted a changed native container ID")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalInspect {
    target: String,
    image: String,
    path: String,
    row: [Value; 1],
}

impl LocalInspect {
    fn verify(&self, approved: &Config) -> io::Result<()> {
        let binding = fixture_request(approved, &self.target);
        let instance = binding.select(approved.clone())?;
        binding_matches(&binding, &instance)?;
        let [row] = &self.row;
        let state = &row["State"];
        if row["Id"] != binding.container
            || !row["Image"]
                .as_str()
                .is_some_and(|image| image.strip_prefix("sha256:").unwrap_or(image) == self.image)
            || row["HostConfig"]["NetworkMode"] != format!("ns:{}", self.path)
            || !row["Created"]
                .as_str()
                .is_some_and(|created| !created.is_empty())
            || state["Status"] != "created"
            || state["Pid"] != 0
            || state["Running"] != false
            || state["StartedAt"] != "0001-01-01T00:00:00Z"
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

pub(super) fn check_owner_local_inspect() {
    let approved = fixture_config();
    let mut inspected: LocalInspect =
        serde_json::from_slice(&fixture_input()).expect("read exact owner-local inspect fixture");
    inspected
        .verify(&approved)
        .expect("verify exact stopped binding");

    let id = inspected.row[0]["Id"].clone();
    inspected.row[0]["Id"] = json!(if id == ID { OTHER } else { ID });
    assert!(inspected.verify(&approved).is_err());
    inspected.row[0]["Id"] = id;
    let path = std::mem::replace(&mut inspected.path, "/run/wrong-namespace".into());
    assert!(inspected.verify(&approved).is_err());
    inspected.path = path;
    inspected.target = if inspected.target == ID { OTHER } else { ID }.into();
    assert!(inspected.verify(&approved).is_err());
}

fn instance() -> Value {
    json!({
        "id": "podman-owner", "runtime": "podman", "owner_uid": 1001,
        "socket": "/run/user/1001/podman/podman.sock",
        "bindings": [{"deployment": "worker", "container_id": ID}]
    })
}

fn config(instance: &Value) -> Config {
    Config::parse(
        json!({"version":1, "instances":[instance]})
            .to_string()
            .as_bytes(),
    )
    .unwrap()
}

fn request(target: &str) -> StoppedBinding<'_> {
    StoppedBinding {
        scope: Scope::Rootless(Runtime::Podman, 1001),
        instance: "podman-owner",
        target,
        container: ID,
    }
}

fn configured_target(config: &Config) -> String {
    config.instances[0]
        .reconcile(None, 0)
        .unwrap()
        .remove(0)
        .target
        .id
}

fn native_row() -> Value {
    json!({
        "Id": ID, "State": "created", "Pid": 0, "Pod": "", "PodName": "",
        "IsInfra": false, "Exited": false, "Labels": {}, "Names": ["worker"]
    })
}

#[test]
fn native_created_row_matches_the_existing_configured_target() {
    let config = config(&instance());
    let target = configured_target(&config);
    let mut renamed = native_row();
    renamed["Names"] = json!(["renamed-worker"]);
    let list = json!([renamed]).to_string();
    assert!(verify_native_list(&request(&target), config, list.as_bytes()).is_ok());
}

#[test]
fn stopped_profile_mode_requires_an_explicit_research_build() {
    let flag = std::ffi::OsString::from("--verify-rootless-podman-profile");
    let selection = crate::mode(std::slice::from_ref(&flag));
    #[cfg(not(all(feature = "research-podman-stopped-profile", debug_assertions)))]
    assert!(selection.is_err());
    #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
    assert!(matches!(selection, Ok(Mode::VerifyPodmanProfile)));
    assert!(crate::mode(&[flag, "extra".into()]).is_err());
}

#[test]
fn native_diagnostic_requires_an_explicit_listener_and_preserves_the_verifier() {
    let valid = [
        "--diagnose-rootless-podman-stopped",
        "1001",
        "1002",
        "42",
        "podman-owner",
        OTHER,
        ID,
    ]
    .map(std::ffi::OsString::from);
    let Mode::DiagnosePodmanStopped(request) = crate::mode(&valid).unwrap() else {
        panic!("Expected the diagnostic command");
    };
    assert!(request.binding.scope == Scope::Rootless(Runtime::Podman, 1001));
    assert_eq!((request.gid, request.pid), (1002, 42));
    assert!(crate::mode(&valid[..6]).is_err());
    let mut malformed = valid;
    malformed[3] = "listener-name".into();
    assert!(crate::mode(&malformed).is_err());
    let ordinary = [
        "--verify-rootless-stopped-binding",
        "podman",
        "1001",
        "podman-owner",
        OTHER,
        ID,
    ]
    .map(std::ffi::OsString::from);
    assert!(matches!(crate::mode(&ordinary), Ok(Mode::VerifyStopped(_))));
}

#[test]
fn diagnostic_accepts_only_the_expected_podman_engine_and_version() {
    let engine = json!({"Name":"Podman Engine", "Version":"5.4.2"});
    let version = json!({"Version":"5.4.2", "Components":[engine, {"Name":"Conmon"}]});
    let verify = |value: &Value| verify_version(value.to_string().as_bytes());
    assert!(verify(&version).is_ok());
    for (pointer, value) in [
        ("/Version", json!("5.4.3")),
        ("/Components/0/Version", json!("5.4.3")),
        ("/Components/0/Version", Value::Null),
        ("/Components/0/Name", json!("Engine")),
        ("/Components/1", engine.clone()),
        ("/Components/1", json!({"Name":"Engine", "Version":"5.4.2"})),
        ("/Components/0", json!(["Podman Engine", "5.4.2"])),
    ] {
        let mut changed = version.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(verify(&changed).is_err(), "changed {pointer}");
    }
}

#[test]
fn native_list_requires_the_exact_configured_rootless_binding() {
    let approved = instance();
    let target = configured_target(&config(&approved));
    let list = json!([native_row()]).to_string();
    let verify = |request: &StoppedBinding<'_>, instance: &Value| {
        verify_native_list(request, config(instance), list.as_bytes())
    };
    let mut check = request(&target);
    for scope in [
        Scope::Configured,
        Scope::Rootful(Runtime::Podman),
        Scope::Rootless(Runtime::Docker, 1001),
        Scope::Rootless(Runtime::Podman, 1002),
    ] {
        check.scope = scope;
        assert!(verify(&check, &approved).is_err());
    }
    assert!(verify(&request(OTHER), &approved).is_err());
    assert!(verify(&request("not-a-target-id"), &approved).is_err());
    for (pointer, value) in [
        ("/id", json!("same-owner-other-instance")),
        ("/socket", json!("/run/user/1001/podman//podman.sock")),
        ("/bindings/0/container_id", json!(OTHER)),
    ] {
        let mut changed = approved.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(verify(&request(&target), &changed).is_err());
    }
    let mut compose = approved;
    compose["bindings"][0]["compose"] = json!({"project":"a", "service":"b", "replica":1});
    let compose_target = configured_target(&config(&compose));
    assert!(verify(&request(&compose_target), &compose).is_err());
}

#[test]
fn native_list_refuses_extra_rows_or_missing_and_invalid_evidence() {
    let config = config(&instance());
    let target = configured_target(&config);
    let verify =
        |list: &str| verify_native_list(&request(&target), config.clone(), list.as_bytes());
    let valid = native_row();
    let mut other = valid.clone();
    other["Id"] = json!(OTHER);
    assert!(verify("[]").is_err());
    assert_eq!(
        verify(&" ".repeat(MAX_LIST_BYTES + 1)).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(verify(&json!([valid, valid]).to_string()).is_err());
    assert!(verify(&json!([valid, other]).to_string()).is_err());
    let positional = json!([[ID, "created", 0, "", "", false, false, {}]]);
    assert!(verify(&positional.to_string()).is_err());
    let duplicate = format!(
        "[{{\"Pid\":0,{}]",
        valid.to_string().trim_start_matches('{')
    );
    assert!(verify(&duplicate).is_err());
    for field in valid
        .as_object()
        .unwrap()
        .keys()
        .filter(|key| *key != "Names")
    {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            verify(&json!([missing]).to_string()).is_err(),
            "missing {field}"
        );
    }
    for (field, value) in [
        ("Id", json!(OTHER)),
        ("Id", json!("aaaaaaaaaaaa")),
        ("State", json!("exited")),
        ("State", json!("running")),
        ("State", json!("configured")),
        ("Pid", json!(1)),
        ("Pid", json!("0")),
        ("Pod", json!(OTHER)),
        ("PodName", json!("other-pod")),
        ("IsInfra", json!(true)),
        ("Exited", json!(true)),
        ("Labels", Value::Null),
        ("Labels", json!({"com.docker.compose.project":"a"})),
        ("Labels", json!({"io.podman.compose.project":"a"})),
    ] {
        let mut changed = valid.clone();
        changed[field] = value;
        assert!(
            verify(&json!([changed]).to_string()).is_err(),
            "invalid {field}"
        );
    }
}

#[test]
fn preflight_requires_an_explicit_research_build() {
    let flag = std::ffi::OsString::from("--preflight-rootless-podman-profile");
    let selection = crate::mode(std::slice::from_ref(&flag));
    #[cfg(not(all(feature = "research-podman-stopped-profile", debug_assertions)))]
    assert!(selection.is_err());
    #[cfg(all(feature = "research-podman-stopped-profile", debug_assertions))]
    assert!(matches!(selection, Ok(Mode::PreflightPodmanProfile)));
    assert!(crate::mode(&[flag, "extra".into()]).is_err());
}
