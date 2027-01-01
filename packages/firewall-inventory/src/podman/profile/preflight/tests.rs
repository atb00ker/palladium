use std::io::Write;
use std::os::unix::net::UnixStream;

use serde_json::json;
use tempfile::NamedTempFile;

use crate::config::Config;
use crate::podman::profile::Check;

use super::*;

fn image() -> Value {
    json!({"Id":"b".repeat(64),"Digest":format!("sha256:{}", "c".repeat(64)),
        "Os":"linux","Architecture":"amd64","Labels":null,
        "Config":{"Cmd":["/bin/sh"],"Env":["A=a","B=b","C=c","D=d","E=e"],"WorkingDir":"/"}})
}

fn approval() -> Value {
    let image = image();
    json!({"version":1,"image_digest":image["Digest"],"image_config_digest":digest(&image["Config"]).unwrap(),
        "setup":{"uid":1141,"gid":1141,"pid":42,"socket":[3,4,5,6],"parent":[7,8],
            "instance":"owner","image_id":image["Id"],"home":"/home/owner",
            "slice":format!("palladium{}.slice","d".repeat(32))}})
}

#[test]
fn require_exact_approval_without_a_binding() {
    let text = approval().to_string();
    Request::parse(text.as_bytes()).unwrap();
    assert!(Request::parse(text.replacen('{', r#"{"version":1,"#, 1).as_bytes()).is_err());
    assert!(
        Request::parse(
            text.replace(r#""pid":42"#, r#""pid":42,"pid":42"#)
                .as_bytes()
        )
        .is_err()
    );
    for (field, value) in [
        ("/version", json!(2)),
        ("/image_digest", json!("c".repeat(64))),
        ("/image_config_digest", json!("A".repeat(64))),
        ("/setup/pid", json!(1)),
        ("/setup/gid", json!(0)),
        ("/setup/uid", json!(65534)),
        ("/setup/image_id", json!("short")),
        ("/setup/parent", json!([7, 0])),
        ("/setup/socket", json!([3, 0, 5, 6])),
        ("/setup/home", Value::Null),
        ("/setup", json!([])),
    ] {
        let mut bad = approval();
        *bad.pointer_mut(field).unwrap() = value;
        assert!(
            Request::parse(bad.to_string().as_bytes()).is_err(),
            "{field}"
        );
    }
    for field in ["token", "target", "container", "operation"] {
        let mut bad = approval();
        bad["setup"][field] = json!("a".repeat(64));
        assert!(Request::parse(bad.to_string().as_bytes()).is_err());
    }
}

#[test]
fn empty_means_only_an_empty_list() {
    empty(b"[]").unwrap();
    for invalid in ["null", "{}", "[null]", "[{}]", "[]x"] {
        assert!(empty(invalid.as_bytes()).is_err());
    }
}

#[test]
fn exact_image_and_configuration() {
    let approved = Request::parse(approval().to_string().as_bytes()).unwrap();
    let text = image().to_string();
    approved.image(text.as_bytes()).unwrap();
    assert!(
        approved
            .image(text.replacen('{', r#"{"Labels":null,"#, 1).as_bytes())
            .is_err()
    );
    let mut missing = image();
    missing.as_object_mut().unwrap().remove("Labels");
    assert!(approved.image(missing.to_string().as_bytes()).is_err());
    for (path, value) in [
        ("/Id", json!("a".repeat(64))),
        ("/Digest", json!(format!("sha256:{}", "a".repeat(64)))),
        ("/Os", json!("other")),
        ("/Architecture", json!("arm64")),
        ("/Labels", json!({})),
        ("/Config/Cmd/0", json!("/other")),
        ("/Config/Env/4", json!("E=other")),
        ("/Config/WorkingDir", json!("/other")),
        (
            "/Config",
            json!([["/bin/sh"], ["A=a", "B=b", "C=c", "D=d", "E=e"], "/"]),
        ),
    ] {
        let mut bad = image();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(
            approved.image(bad.to_string().as_bytes()).is_err(),
            "{path}"
        );
    }
    for key in ["Entrypoint", "Healthcheck", "HealthCheck", "Volumes"] {
        for parent in ["", "/Config"] {
            let mut bad = image();
            bad.pointer_mut(parent).unwrap()[key] = Value::Null;
            assert!(approved.image(bad.to_string().as_bytes()).is_err());
        }
    }
}

fn held(file: &mut NamedTempFile) -> Approval {
    let bytes = approval().to_string().into_bytes();
    file.write_all(&bytes).unwrap();
    let read = File::open(file.path()).unwrap();
    Approval {
        original: socket_identity(&read.metadata().unwrap()),
        request: Request::parse(&bytes).unwrap(),
        bytes,
        file: read,
    }
}

#[cfg(feature = "research-podman-create")]
#[test]
fn historical_image_requires_the_original_digest_and_all_three_identity_fields() {
    use sha2::{Digest, Sha256};

    let mut file = NamedTempFile::new().unwrap();
    let current = held(&mut file);
    let mut old = approval();
    old["setup"]["pid"] = json!(61);
    old["setup"]["socket"] = json!([11, 12, 13, 14]);
    old["setup"]["parent"] = json!([15, 16]);
    let bytes = |document: &Value| serde_json::to_vec(document).unwrap();
    let bound = |data: &[u8]| Sha256::digest(data).into();
    current
        .check_historical_image(&bytes(&old), bound(&bytes(&old)))
        .unwrap();
    assert!(
        current
            .check_historical_image(&bytes(&old), current.fingerprint())
            .is_err()
    );
    for (field, value) in [
        ("/setup/image_id", json!("a".repeat(64))),
        ("/image_digest", json!(format!("sha256:{}", "a".repeat(64)))),
        ("/image_config_digest", json!("a".repeat(64))),
    ] {
        let mut changed = old.clone();
        *changed.pointer_mut(field).unwrap() = value;
        let bytes = bytes(&changed);
        assert!(
            current
                .check_historical_image(&bytes, bound(&bytes))
                .is_err(),
            "{field}"
        );
    }
}

#[test]
fn refuse_stream_writable_descriptor_and_changed_source() {
    assert!(Approval::read(UnixStream::pair().unwrap().0).is_err());
    let mut file = NamedTempFile::new().unwrap();
    let pinned = held(&mut file);
    pinned.check().unwrap();
    assert!(Approval::read(file.as_file()).is_err());
    file.as_file().write_all_at(b"x", 0).unwrap();
    assert!(pinned.check().is_err());
    let mut second = NamedTempFile::new().unwrap();
    let removed = held(&mut second);
    drop(second);
    assert!(removed.check().is_err());
}

#[test]
fn require_exactly_one_conventional_unbound_instance_for_owner() {
    let mut file = NamedTempFile::new().unwrap();
    let pinned = held(&mut file);
    let config = json!({"version":1,"instances":[{
        "id":"owner","owner_uid":1141,"runtime":"podman",
        "socket":"/run/user/1141/podman/podman.sock","bindings":[]
    }]});
    let select = |value: &Value| {
        pinned.setup().select(
            Config::parse(value.to_string().as_bytes()).unwrap(),
            &Check::Empty(&pinned),
        )
    };
    select(&config).unwrap();
    for (field, value) in [
        ("id", json!("other")),
        ("runtime", json!("docker")),
        ("socket", json!("/run/user/1141/other.sock")),
        (
            "bindings",
            json!([{"deployment":"worker","container_id":"a".repeat(64)}]),
        ),
    ] {
        let mut bad = config.clone();
        bad["instances"][0][field] = value;
        assert!(select(&bad).is_err());
    }
    let mut extra = config;
    extra["instances"].as_array_mut().unwrap().push(json!({
        "id":"other","owner_uid":1141,"runtime":"docker",
        "socket":"/run/user/1141/docker.sock","bindings":[]
    }));
    assert!(select(&extra).is_err());
}
