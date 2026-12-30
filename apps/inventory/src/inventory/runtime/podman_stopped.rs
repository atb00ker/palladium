//! Offline proof of the narrow stopped-list predicate. A live caller would
//! need a trusted `Config::read` and the response from the exact pinned API.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::{fmt, io};

use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use crate::inventory::config::{Config, Runtime, full_id, identifier};
use crate::inventory::runtime::MAX_LIST_BYTES;
use crate::inventory::{Scope, StoppedBinding};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeRow {
    id: String,
    state: String,
    pid: u32,
    pod: String,
    pod_name: String,
    is_infra: bool,
    exited: bool,
    labels: BTreeMap<String, String>,
}

struct NativeObject(NativeRow);

impl<'de> Deserialize<'de> for NativeObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = NativeObject;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a native Podman row object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                NativeRow::deserialize(MapAccessDeserializer::new(map)).map(NativeObject)
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }
}

fn verify_native_list(
    request: &StoppedBinding<'_>,
    config: Config,
    bytes: &[u8],
) -> io::Result<()> {
    if !matches!(request.scope, Scope::Rootless(Runtime::Podman, _))
        || !identifier(request.instance)
        || !full_id(request.target)
        || !full_id(request.container)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let instance = request.select(config)?;
    let binding = instance
        .bindings
        .iter()
        .find(|binding| binding.container_id == request.container && binding.compose.is_none())
        .ok_or(io::ErrorKind::PermissionDenied)?;
    if instance.target_id(binding.target_key())? != request.target {
        return Err(io::ErrorKind::PermissionDenied.into());
    }

    if bytes.len() > MAX_LIST_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let [NativeObject(row)]: [NativeObject; 1] = serde_json::from_slice(bytes)?;
    if row.id != request.container
        || row.state != "created"
        || row.pid != 0
        || !row.pod.is_empty()
        || !row.pod_name.is_empty()
        || row.is_infra
        || row.exited
        || row.labels.keys().any(|label| {
            label.starts_with("com.docker.compose.") || label.starts_with("io.podman.compose.")
        })
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FIXTURE_CONFIG: &str = "/run/palladium-rootless/native-stopped-binding.json";

#[test]
#[ignore = "requires root in the disposable offline QEMU Podman inventory fixture"]
fn stock_native_list_matches_protected_binding() {
    assert!(rustix::process::getuid().is_root() && rustix::process::geteuid().is_root());
    let vm = Command::new("/usr/bin/systemd-detect-virt")
        .arg("--vm")
        .output()
        .expect("detect guest virtualization");
    assert!(
        vm.status.success() && vm.stdout == b"qemu\n",
        "Expected a QEMU guest"
    );

    let approved = Config::read(Path::new(FIXTURE_CONFIG)).expect("read protected fixture config");
    let [instance] = approved.instances.as_slice() else {
        panic!("Expected one configured fixture instance");
    };
    let [binding] = instance.bindings.as_slice() else {
        panic!("Expected one configured fixture binding");
    };
    assert!(instance.id == "pause-proof" && binding.deployment == "reservation-proof");
    let target = configured_target(&approved);
    let expected = StoppedBinding {
        scope: Scope::Rootless(Runtime::Podman, instance.owner_uid),
        instance: &instance.id,
        target: &target,
        container: &binding.container_id,
    };
    let mut raw = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_LIST_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .expect("read private native response");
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
