//! One isolated, disposable QEMU transaction. No ordinary ticket or start path.
mod origin;
mod transport;

use std::io::{Read, Write, stdin, stdout};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::net::{SocketFlags, accept_with};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::linux::broker::verify_stopped;
use crate::linux::incarnation::Broker;
use crate::linux::netns_probe::present::init::origin::{Callback, Foreign, Listener, pending};
use crate::linux::netns_probe::present::mounts::{MountMode, MountProof};
use crate::linux::netns_probe::present::{Presented, open_owner_path, present};
use crate::linux::netns_probe::reservation::{Reservation, Subject};
use crate::linux::netns_probe::{Process, Request, file_id, members, trusted_command};
use crate::linux::peer::{Peer, open};
use crate::linux::protocol::{Channel, Frame, Reply};
use crate::linux::store::{Assignment, Plan, read};
use crate::linux::{Engine, full_id};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    instance: String,
    target: String,
    container: String,
    listener: u32,
    foreign: Option<u32>,
    inventory_probe_sha256: Option<[u8; 32]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalInspect {
    image: String,
    row: [Value; 1],
}

fn verify_local_inspect(plan: &Plan, reservation: &Reservation<'_>, sha256: &[u8; 32]) {
    const TEST: &str =
        "inventory::runtime::podman_stopped::owner_local_inspect_matches_protected_binding";
    // Pin after namespace setup so the creator and presenter retain their exact descriptor sets.
    let binary = open(
        "/usr/lib/palladium/native-stopped-binding-test",
        OFlags::RDONLY | OFlags::NONBLOCK,
    )
    .unwrap();
    let metadata = binary.metadata().unwrap();
    assert!(metadata.is_file());
    assert_eq!(
        (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
        (0, 0, 0o700)
    );
    assert_eq!(metadata.nlink(), 1);
    let actual: [u8; 32] = Sha256::digest(read(&binary, 64 * 1024 * 1024).unwrap()).into();
    assert_eq!(&actual, sha256);
    let executable = format!("/proc/{}/fd/{}", std::process::id(), binary.as_raw_fd());
    announce("PALLADIUM_LOCAL_INSPECT");
    let observed: LocalInspect = serde_json::from_slice(&message(25)).unwrap();
    assert!(full_id(&observed.image));
    if observed.row[0]["Id"] != plan.container_id {
        announce("PALLADIUM_LOCAL_REFUSED_ID");
        panic!("Owner-local response did not match the assigned container");
    }
    let proof = json!({
        "target": plan.target.id,
        "path": reservation.path(),
        "image": observed.image,
        "row": observed.row,
    });
    let mut verifier = trusted_command("/usr/bin/timeout")
        .args([
            "--kill-after=2",
            "15",
            &executable,
            "--ignored",
            "--exact",
            TEST,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(verifier.stdin.take().unwrap(), &proof).unwrap();
    let outcome = verifier.wait_with_output().unwrap();
    drop(binary);
    assert!(outcome.status.success());
    let expected = format!("test {TEST} ... ok");
    assert!(
        outcome
            .stdout
            .split(|byte| *byte == b'\n')
            .any(|line| line == expected.as_bytes())
    );
}

// Each line is a separate driver step. Also accept EOF after the original
// positive fixture's JSON selection. Do not wait indefinitely on a dead driver.
pub(super) fn message(seconds: u64) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut bytes = Vec::new();
    let mut source = stdin().lock();
    loop {
        let remaining = deadline.checked_duration_since(Instant::now()).unwrap();
        let wait = Timespec::try_from(remaining).unwrap();
        assert_eq!(
            poll(&mut [PollFd::new(&source, PollFlags::IN)], Some(&wait)).unwrap(),
            1
        );
        let mut block = [0; 1024];
        let used = source.read(&mut block).unwrap();
        bytes.extend_from_slice(&block[..used]);
        assert!(bytes.len() <= 4096);
        if used == 0 || bytes.ends_with(b"\n") {
            return bytes;
        }
    }
}

fn announce(marker: &str) {
    let mut writer = stdout().lock();
    writeln!(writer, "{marker}").unwrap();
    writer.flush().unwrap();
}

fn select(reservation: &Reservation<'_>, views: &Presented<'_>) -> Selection {
    let MountProof::HostSlave { shared_group, .. } = &views.proof else {
        panic!("Expected stock Podman pause view");
    };
    let evidence = json!({
        "path": reservation.path(),
        "network": file_id(views.network),
        "placeholder": file_id(views.placeholder),
        "user": file_id(views.user),
        "mount": file_id(views.mount),
        "master_group": shared_group,
    });
    writeln!(stdout().lock(), "PALLADIUM_RESERVED {evidence}").unwrap();
    stdout().flush().unwrap();
    let selection: Selection = serde_json::from_slice(&message(75)).unwrap();
    assert!(full_id(&selection.container) && full_id(&selection.target));
    assert_eq!(selection.instance, "pause-proof");
    selection
}

fn callback(broker: &Broker, wire: &UnixStream, plan: &Plan) -> (Channel, Peer, String, Callback) {
    let mut watch = [
        PollFd::new(&broker.listener, PollFlags::IN),
        PollFd::new(wire, PollFlags::IN),
    ];
    let wait = Timespec {
        tv_sec: 25,
        tv_nsec: 0,
    };
    assert_eq!(poll(&mut watch, Some(&wait)).unwrap(), 1);
    assert_eq!(watch[0].revents(), PollFlags::IN, "missing create callback");
    let channel =
        Channel::open(accept_with(&broker.listener, SocketFlags::CLOEXEC).unwrap()).unwrap();
    let peer = Peer::new(&channel, plan.owner_uid).unwrap();
    let Frame::Create { id: actual, bundle } = channel.receive().unwrap() else {
        panic!("Expected a single create");
    };
    assert_eq!(actual, plan.container_id);
    assert_eq!(bundle, plan.runtime().bundle());
    let origin = Callback::pin(&channel);
    (channel, peer, bundle, origin)
}

#[derive(PartialEq, Eq)]
enum Trial {
    Init,
    LocalInit,
    Foreign,
    Transport,
    LocalTransport,
}

fn once(request: &Request, reservation: Reservation<'_>, views: &Presented<'_>, trial: Trial) {
    let negative = trial == Trial::Foreign;
    let selected = select(&reservation, views);
    assert_eq!(selected.foreign.is_some(), negative);
    assert_eq!(
        selected.inventory_probe_sha256.is_some(),
        matches!(trial, Trial::LocalInit | Trial::LocalTransport)
    );
    let uid = request.uid;
    let broker = Broker::fresh(uid).unwrap();
    let assignment = Assignment::open(uid, &selected.container).unwrap();
    let plan = &assignment.plan;
    assert_eq!(plan.engine, Engine::Podman);
    assert_eq!(plan.target.id, selected.target);
    assert_eq!(plan.nonce, reservation.nonce());
    assignment.require_idle().unwrap();
    let api = Listener::pin(uid, selected.listener);
    let foreign = selected.foreign.map(|pid| Foreign::pin(uid, pid, &api));
    let mut wire = api.connect(request, views);
    if let Some(sha256) = &selected.inventory_probe_sha256 {
        views.verify(&reservation);
        verify_local_inspect(plan, &reservation, sha256);
        views.verify(&reservation);
        api.check(request, views, &wire);
    } else {
        verify_stopped(plan, &selected.instance).unwrap();
    }
    let subject = Subject {
        plan,
        instance: &selected.instance,
    };
    let bound = reservation.bind(subject, broker.generation()).unwrap();
    let path = bound.reservation.path();
    let network = file_id(views.network);
    let guard = plan.guard().unwrap();
    let permit = guard.admit().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let check = |wire: &_| {
        broker.check().unwrap();
        assignment.recheck().unwrap();
        assignment.require_idle().unwrap();
        bound.check(subject, broker.generation());
        views.verify_view(&bound.reservation);
        api.check(request, views, wire);
        assert!(Instant::now() < deadline);
    };
    views.verify(&bound.reservation);
    api.alone();
    check(&wire);
    pending(&wire);
    if negative {
        announce("PALLADIUM_FREEZE");
        assert_eq!(message(12), b"FROZEN\n");
        api.stopped();
        api.alone();
        check(&wire);
        pending(&wire);
    }
    // Exactly one request on the verified session. The response is pending
    // while the engine waits for our authenticated wrapper to finish create.
    let id = &plan.container_id;
    write!(wire, "POST /v5.4.2/libpod/containers/{id}/init HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    if negative {
        api.stopped();
        pending(&wire);
        announce("PALLADIUM_PENDING");
    }
    let (channel, peer, bundle, origin) = callback(&broker, &wire, plan);
    let before_reply = || {
        check(&wire);
        assert_eq!(file_id(&peer.file(&path, OFlags::PATH).unwrap()), network);
        peer.check().unwrap();
        pending(&wire);
        origin.matches(request, views, &api)
    };
    let (_, original) = plan.reserved_config(&peer, &bundle).unwrap();
    views.verify(&bound.reservation);
    if !before_reply() {
        // The ordinary origin predicate rejected this callback. Prove it came
        // from the exact other listener before counting a negative trial.
        foreign
            .as_ref()
            .expect("foreign API scope")
            .confirm(request, views, &origin);
        api.stopped();
        pending(&wire);
        drop(channel);
        // No callback can obtain a reply during resume. Retain the broker
        // lock, assignment lock and empty-parent guard for the delayed request.
        drop(broker.listener);
        announce("PALLADIUM_FOREIGN_REFUSED");
        let mut response = Vec::new();
        (&wire).take(16_385).read_to_end(&mut response).unwrap();
        assert!(response.len() <= 16_384 && response.starts_with(b"HTTP/1.1 500 "));
        api.check(request, views, &wire);
        assignment.recheck().unwrap();
        assignment.require_idle().unwrap();
        views.verify(&bound.reservation);
        drop(permit);
        let _still_empty = guard.admit().unwrap();
        announce("PALLADIUM_LATE_REFUSED");
        return;
    }
    assert!(!negative, "unexpected origin accepted");
    channel.send(&Reply::Create).unwrap();
    let Frame::Created { state } = channel.receive().unwrap() else {
        panic!("Expected created state");
    };
    assert_eq!(state.bundle, bundle);
    let (document, digest) = plan.reserved_config(&peer, &bundle).unwrap();
    assert_eq!(digest, original);
    let prepared = plan.prepared(&peer, &state, &document, digest).unwrap();
    assert_eq!(prepared.netns, network);
    let init = Process::pin(state.pid);
    assert_eq!(file_id(&init.dir)[1], prepared.process[1]);
    drop(permit);
    let verify_child = || {
        guard.verify_rootless_podman(prepared.process[2]).unwrap();
        assert_eq!(members(network).unwrap(), [(state.pid, state.pid)]);
        assert_eq!(file_id(&init.ns("net")), network);
        assert_eq!(file_id(&init.ns("user")), file_id(views.user));
        init.check();
    };
    verify_child();
    assert!(before_reply(), "callback changed API scope");
    // Complete OCI create only. No .created publication and no second accept.
    channel.send(&Reply::Created).unwrap();
    drop(channel);
    let mut response = Vec::new();
    (&wire).take(4097).read_to_end(&mut response).unwrap();
    assert!(response.len() <= 4096 && response.ends_with(b"\r\n\r\n"));
    assert!(response.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    let retained = || {
        check(&wire);
        origin.retained(request, views, &api);
        let group = format!(
            "/user.slice/user-{uid}.slice/user@{uid}.service/{}/libpod-{id}.scope/container",
            plan.slice()
        );
        assert_eq!(init.text("cgroup"), format!("0::{group}\n"));
        let status = init.text("status");
        let parent = status
            .lines()
            .find_map(|line| line.strip_prefix("PPid:"))
            .unwrap();
        assert_eq!(parent.trim(), origin.parent.to_string());
        init.check();
        origin.retained(request, views, &api);
        let pidfile =
            format!("/run/user/{uid}/containers/overlay-containers/{id}/userdata/conmon.pid");
        let file = open_owner_path(views.keeper, &pidfile);
        assert!(file.metadata().unwrap().is_file());
        let recorded = String::from_utf8(read(&file, 32).unwrap()).unwrap();
        assert_eq!(recorded.trim(), origin.parent.to_string());
        verify_child();
    };
    retained();
    announce(&format!("PALLADIUM_INIT {} {}", state.pid, origin.parent));
    if matches!(trial, Trial::Transport | Trial::LocalTransport) {
        transport::observe(request, views, plan.nonce, retained);
    }
}

#[test]
#[ignore = "requires a disposable QEMU guest with a dedicated direct Podman API and installed wrapper"]
fn guarded_podman_init() {
    present(MountMode::HostSlave, |request, reservation, views| {
        once(request, reservation, views, Trial::Init)
    });
}

#[test]
#[ignore = "requires the owner-local inspect fixture in a disposable offline QEMU guest"]
fn guarded_podman_local_init() {
    present(MountMode::HostSlave, |request, reservation, views| {
        once(request, reservation, views, Trial::LocalInit)
    });
}

#[test]
#[ignore = "requires two same-owner direct Podman APIs in a disposable guest"]
fn refuses_foreign_init() {
    present(MountMode::HostSlave, |request, reservation, views| {
        once(request, reservation, views, Trial::Foreign)
    });
}

#[test]
#[ignore = "requires a disposable QEMU guest with supervised stock pasta and an isolated receiver"]
fn stopped_transport() {
    present(MountMode::HostSlave, |request, reservation, views| {
        once(request, reservation, views, Trial::Transport)
    });
}

#[test]
#[ignore = "requires owner-local inventory and supervised stock pasta in an offline QEMU guest"]
fn stopped_local_transport() {
    present(MountMode::HostSlave, |request, reservation, views| {
        once(request, reservation, views, Trial::LocalTransport)
    });
}
