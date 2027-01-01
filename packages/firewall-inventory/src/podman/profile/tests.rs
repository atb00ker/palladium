use std::io::Write;
use std::os::unix::net::UnixStream;

use serde_json::{Value, json};

use super::*;

fn parse(bytes: &[u8]) -> io::Result<Subject> {
    let (reader, mut writer) = UnixStream::pair()?;
    writer.write_all(bytes)?;
    drop(writer);
    read_request(reader)
}

fn config() -> Value {
    json!({"version":1,"instances":[{
        "id":"owner", "owner_uid":1141, "runtime":"podman",
        "socket":"/run/user/1141/podman/podman.sock",
        "bindings":[{"deployment":"worker","container_id":"a".repeat(64)}]
    }]})
}

fn subject() -> Value {
    let config = Config::parse(config().to_string().as_bytes()).unwrap();
    let instance = &config.instances[0];
    let target = instance
        .target_id(instance.bindings[0].target_key())
        .unwrap();
    json!({"uid":1141,"gid":1141,"pid":42,"socket":[3,4,5,6],"parent":[7,8],
        "instance":"owner","target":target,"container":"a".repeat(64),"image_id":"b".repeat(64),
        "name":"demo","home":"/home/owner","slice":format!("palladium{}.slice","d".repeat(32)),
        "token":"e".repeat(32)})
}

#[test]
fn bounded_private_request_only() {
    let text = subject().to_string();
    let request = parse(text.as_bytes()).unwrap();
    request.validate().unwrap();
    assert!(parse(format!("{text}{}", " ".repeat(MAX_REQUEST)).as_bytes()).is_err());
    assert!(parse(text.replacen('{', r#"{"pid":43,"#, 1).as_bytes()).is_err());
    assert!(parse(text.replacen('{', r#"{"operation":"start","#, 1).as_bytes()).is_err());
    assert!(parse(b"[]").is_err());
    for (key, value) in [
        ("slice", json!("../other")),
        ("home", json!("/home/../owner")),
        ("uid", json!(0)),
        ("pid", json!(1)),
        ("token", json!("")),
        ("image_id", json!("short")),
    ] {
        let mut bad = subject();
        bad[key] = value;
        assert!(
            parse(bad.to_string().as_bytes())
                .unwrap()
                .validate()
                .is_err()
        );
    }
}

#[test]
fn require_one_conventional_protected_binding() {
    let request = parse(subject().to_string().as_bytes()).unwrap();
    let check = |value: &Value| {
        request.validate()?.select(
            Config::parse(value.to_string().as_bytes()).unwrap(),
            &Check::Stopped(&request),
        )
    };
    check(&config()).unwrap();
    for (key, value) in [
        ("socket", json!("/run/user/1141/other.sock")),
        ("runtime", json!("docker")),
        ("id", json!("other")),
        ("bindings", json!([])),
        (
            "bindings",
            json!([{"deployment":"worker","container_id":"b".repeat(64)}]),
        ),
        (
            "bindings",
            json!([{"deployment":"other","container_id":"a".repeat(64)}]),
        ),
    ] {
        let mut bad = config();
        bad["instances"][0][key] = value;
        assert!(check(&bad).is_err());
    }
    let mut extra = config();
    extra["instances"][0]["bindings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"deployment":"other","container_id":"b".repeat(64)}));
    assert!(check(&extra).is_err());
}

#[test]
fn require_exact_native_headers_once() {
    let mut map = HeaderMap::new();
    map.insert("server", "Libpod/5.4.2 (linux)".parse().unwrap());
    assert!(headers(&map).is_err());
    map.insert("libpod-api-version", "5.4.2".parse().unwrap());
    headers(&map).unwrap();
    map.append("server", "Libpod/5.4.2 (linux)".parse().unwrap());
    assert!(headers(&map).is_err());
}

#[test]
fn exact_native_info_and_caps() {
    let request = parse(subject().to_string().as_bytes())
        .unwrap()
        .validate()
        .unwrap();
    let caps = (0..11)
        .map(|id| format!("CAP_{id}"))
        .collect::<Vec<_>>()
        .join(",");
    let info = json!({"version":{"Version":"5.4.2","APIVersion":"5.4.2","Os":"linux","OsArch":"linux/amd64"},
        "host":{"os":"linux","arch":"amd64","security":{"rootless":true,"capabilities":caps},
        "cgroupManager":"systemd","cgroupVersion":"v2","ociRuntime":null,"conmon":null},
        "store":{"graphRoot":request.graph_root(),"runRoot":request.run_root(),"imageStore":{"number":1},
        "containerStore":{"number":1}}});
    let check = |row: &Value| fields::info(&request, row.to_string().as_bytes(), 1);
    assert_eq!(check(&info).unwrap().len(), 11);
    let preflight = |row: &Value| fields::info(&request, row.to_string().as_bytes(), 0);
    assert!(preflight(&info).is_err());
    let mut empty = info.clone();
    empty["store"]["containerStore"]["number"] = json!(0);
    preflight(&empty).unwrap();
    assert!(check(&empty).is_err());
    for (path, value) in [
        ("/version/Version", json!("5.4.3")),
        ("/version/APIVersion", json!("5.4.1")),
        ("/host/security/rootless", json!(false)),
        ("/host/ociRuntime", json!({})),
        ("/store/graphRoot", json!("/other")),
        ("/store/containerStore/number", json!(2)),
        (
            "/host/security/capabilities",
            json!(format!("{caps},CAP_1")),
        ),
    ] {
        let mut bad = info.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(check(&bad).is_err(), "{path}");
    }
}

#[test]
fn require_one_never_started_subject_in_both_reads() {
    let request = parse(subject().to_string().as_bytes()).unwrap();
    let labels = json!({"org.palladium.fixture.inventory":request.token});
    let list = json!([{"Id":request.container,"ImageID":request.image_id,"Labels":labels,
        "Names":["demo"],"State":"created","Pid":0,"Pod":"","PodName":"","IsInfra":false,"Exited":false}]);
    let check_list = |row: &Value| fields::list(&request, row.to_string().as_bytes());
    check_list(&list).unwrap();
    for (key, value) in [
        ("Id", json!("c".repeat(64))),
        ("Pid", json!(1)),
        ("Labels", Value::Null),
        ("Names", json!(["other"])),
        ("Labels", json!({"com.docker.compose.project":"demo"})),
    ] {
        let mut bad = list.clone();
        bad[0][key] = value;
        assert!(check_list(&bad).is_err(), "{key}");
    }
    let defaults = vec!["CAP_A".to_owned()];
    let inspection = json!({"Id":request.container,"Image":request.image_id,"Name":"demo","OCIRuntime":MANAGED,
        "Pod":"","IsInfra":false,"RestartCount":0,"Mounts":[],"Path":"/bin/true","Args":["/bin/true"],
        "BoundingCaps":null,"EffectiveCaps":null,
        "State":{"Status":"created","Pid":0,"StartedAt":"0001-01-01T00:00:00Z",
                 "Running":false,"Paused":false,"Dead":false,"Restarting":false},
        "Config":{"Labels":labels,"Cmd":["/bin/true"],"Entrypoint":null},
        "HostConfig":{"CgroupManager":"systemd","CgroupParent":request.slice,"Cgroups":"default",
            "CgroupMode":"private","PidMode":"private","IpcMode":"private","UTSMode":"private",
            "NetworkMode":"pasta","PortBindings":{},"PublishAllPorts":false,"AutoRemove":false,
            "RestartPolicy":{"Name":"no"},"Privileged":false,"CapDrop":defaults,"CapAdd":[],
            "SecurityOpt":["no-new-privileges"]}});
    let check = |row: &Value| {
        fields::inspect(
            &request,
            &defaults,
            super::BASELINE_COMMAND,
            "pasta",
            row.to_string().as_bytes(),
        )
    };
    check(&inspection).unwrap();
    let reserved_mode =
        "ns:/run/palladium-rootless/netns/1000/00000000000000000000000000000001/net";
    let mut reserved = inspection.clone();
    reserved["HostConfig"]["NetworkMode"] = json!(reserved_mode);
    assert!(check(&reserved).is_err());
    assert!(
        fields::inspect(
            &request,
            &defaults,
            super::BASELINE_COMMAND,
            reserved_mode,
            reserved.to_string().as_bytes()
        )
        .is_ok()
    );
    reserved["HostConfig"]["NetworkMode"] =
        json!("ns:/run/palladium-rootless/netns/1001/00000000000000000000000000000001/net");
    assert!(
        fields::inspect(
            &request,
            &defaults,
            super::BASELINE_COMMAND,
            reserved_mode,
            reserved.to_string().as_bytes()
        )
        .is_err()
    );
    for (path, value) in [
        ("/OCIRuntime", json!("crun")),
        ("/State/Running", json!(true)),
        ("/State/Pid", json!(false)),
        ("/Image", json!("c".repeat(64))),
        ("/Config/Labels", json!({})),
        ("/HostConfig/CgroupParent", json!("other.slice")),
        ("/HostConfig/CapDrop", json!(["ALL"])),
        ("/HostConfig/Privileged", json!(true)),
        ("/HostConfig/Cgroups", json!("no-conmon")),
        ("/State/StartedAt", json!("prior")),
    ] {
        let mut bad = inspection.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(check(&bad).is_err(), "{path}");
    }
    #[cfg(feature = "research-podman-egress")]
    {
        let command = super::PODMAN_FIXTURE_COMMAND;
        let mut egress = inspection.clone();
        egress["Path"] = json!(command[0]);
        egress["Args"] = json!(command[1..]);
        egress["Config"]["Cmd"] = json!(command);
        let check_egress = |row: &Value| {
            fields::inspect(
                &request,
                &defaults,
                command,
                "pasta",
                row.to_string().as_bytes(),
            )
        };
        assert!(check_egress(&egress).is_ok());
        assert!(check(&egress).is_err());
        assert!(check_egress(&inspection).is_err());
        let mut extra = command[1..].to_vec();
        extra.push("extra");
        for (path, value) in [
            ("/Path", json!("/bin/true")),
            ("/Args", json!(extra)),
            ("/Args", json!(command)),
            ("/Config/Cmd", json!(super::BASELINE_COMMAND)),
        ] {
            let mut wrong = egress.clone();
            *wrong.pointer_mut(path).unwrap() = value;
            assert!(check_egress(&wrong).is_err(), "{path}");
        }
    }
    let mut metadata = inspection;
    metadata["Config"]["CreateCommand"] = json!(["podman", "create", "--cgroups=no-conmon"]);
    assert!(check(&metadata).is_err());
}
