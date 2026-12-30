//! One isolated, disposable QEMU transaction. No ordinary ticket or start path.
mod origin;

use std::io::{Read, Write, stdin, stdout};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::net::{SocketFlags, accept_with};
use serde::Deserialize;
use serde_json::json;

use crate::linux::broker::verify_stopped;
use crate::linux::incarnation::Broker;
use crate::linux::netns_probe::present::init::origin::{Callback, Listener, pending};
use crate::linux::netns_probe::present::mounts::{MountMode, MountProof};
use crate::linux::netns_probe::present::{Presented, open_owner_path, present};
use crate::linux::netns_probe::reservation::{Reservation, Subject};
use crate::linux::netns_probe::{Process, Request, file_id, members};
use crate::linux::peer::Peer;
use crate::linux::protocol::{Channel, Frame, Reply};
use crate::linux::store::{Assignment, read};
use crate::linux::{Engine, full_id};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    instance: String,
    target: String,
    container: String,
    listener: u32,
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
    let mut bytes = Vec::new();
    stdin().lock().take(4097).read_to_end(&mut bytes).unwrap();
    assert!(bytes.len() <= 4096);
    let selection: Selection = serde_json::from_slice(&bytes).unwrap();
    assert!(full_id(&selection.container) && full_id(&selection.target));
    assert_eq!(selection.instance, "pause-proof");
    selection
}

fn once(request: &Request, reservation: Reservation<'_>, views: &Presented<'_>) {
    let selected = select(&reservation, views);
    let uid = request.uid;
    let broker = Broker::bind(uid).unwrap();
    let assignment = Assignment::open(uid, &selected.container).unwrap();
    let plan = &assignment.plan;
    assert_eq!(plan.engine, Engine::Podman);
    assert_eq!(plan.target.id, selected.target);
    assert_eq!(plan.nonce, reservation.nonce());
    assignment.require_idle().unwrap();
    let api = Listener::pin(uid, selected.listener);
    let mut wire = api.connect(request, views);
    verify_stopped(plan, &selected.instance).unwrap();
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
    // Exactly one request on the verified session. The response is pending
    // while the engine waits for our authenticated wrapper to finish create.
    let id = &plan.container_id;
    write!(wire, "POST /v5.4.2/libpod/containers/{id}/init HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    let mut watch = [
        PollFd::new(&broker.listener, PollFlags::IN),
        PollFd::new(&wire, PollFlags::IN),
    ];
    let wait = Timespec {
        tv_sec: 25,
        tv_nsec: 0,
    };
    assert_eq!(poll(&mut watch, Some(&wait)).unwrap(), 1);
    assert_eq!(watch[0].revents(), PollFlags::IN, "missing create callback");
    let channel =
        Channel::open(accept_with(&broker.listener, SocketFlags::CLOEXEC).unwrap()).unwrap();
    let peer = Peer::new(&channel, uid).unwrap();
    let Frame::Create { id: actual, bundle } = channel.receive().unwrap() else {
        panic!("Expected a single create");
    };
    assert_eq!(&actual, id);
    assert_eq!(bundle, plan.runtime().bundle());
    let origin = Callback::pin(&channel);
    let before_reply = || {
        check(&wire);
        origin.check(request, views, &api);
        assert_eq!(file_id(&peer.file(&path, OFlags::PATH).unwrap()), network);
        peer.check().unwrap();
        pending(&wire);
    };
    let (_, original) = plan.reserved_config(&peer, &bundle).unwrap();
    views.verify(&bound.reservation);
    before_reply();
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
    before_reply();
    // Complete OCI create only. No .created publication and no second accept.
    channel.send(&Reply::Created).unwrap();
    drop(channel);
    let mut response = Vec::new();
    (&wire).take(4097).read_to_end(&mut response).unwrap();
    assert!(response.len() <= 4096 && response.ends_with(b"\r\n\r\n"));
    assert!(response.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    check(&wire);
    origin.retained(request, views, &api);
    let pidfile = format!("/run/user/{uid}/containers/overlay-containers/{id}/userdata/conmon.pid");
    let file = open_owner_path(views.keeper, &pidfile);
    assert!(file.metadata().unwrap().is_file());
    let recorded = String::from_utf8(read(&file, 32).unwrap()).unwrap();
    assert_eq!(recorded.trim(), origin.parent.to_string());
    verify_child();
    writeln!(
        stdout().lock(),
        "PALLADIUM_INIT {} {}",
        state.pid,
        origin.parent
    )
    .unwrap();
}

#[test]
#[ignore = "requires a disposable QEMU guest with a dedicated direct Podman API and installed wrapper"]
fn guarded_podman_init() {
    present(MountMode::HostSlave, once);
}
