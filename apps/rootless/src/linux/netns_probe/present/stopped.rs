use std::io::{Read, Write, stdin, stdout};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::OFlags;
use serde::Deserialize;
use serde_json::json;

use crate::linux::broker::verify_stopped;
use crate::linux::full_id;
use crate::linux::netns_probe::present::init::message;
use crate::linux::netns_probe::present::mounts::{MountMode, MountProof};
use crate::linux::netns_probe::present::{Presented, present};
use crate::linux::netns_probe::reservation::{Reservation, fixture_plan};
use crate::linux::netns_probe::{file_id, peer};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stopped {
    home: String,
    instance: String,
    target: String,
    container: String,
}

fn report_reservation(reservation: &Reservation<'_>, views: &Presented<'_>) {
    let MountProof::HostSlave {
        host,
        owner,
        shared_group,
    } = &views.proof
    else {
        panic!("Missing one-way propagation evidence");
    };
    let mut out = stdout().lock();
    let evidence = json!({
        "path": reservation.path(),
        "network": file_id(views.network),
        "placeholder": file_id(views.placeholder),
        "user": file_id(views.user),
        "mount": file_id(views.mount),
        "host_mount_id": host,
        "owner_mount_id": owner,
        "master_group": shared_group,
    });
    writeln!(out, "PALLADIUM_RESERVED {evidence}").unwrap();
    out.flush().unwrap();
}

#[test]
#[ignore = "requires a fresh offline QEMU guest with a dedicated Podman inventory listener"]
fn observe_stopped_podman_inventory() {
    present(MountMode::HostSlave, |_, reservation, views| {
        report_reservation(&reservation, views);
        assert_eq!(message(75), b"OBSERVED\n");
        views.verify_view(&reservation);
    });
}

#[test]
#[ignore = "requires the disposable QEMU stock Podman and stopped inventory fixture"]
fn bind_stopped_podman_namespace() {
    present(MountMode::HostSlave, |request, reservation, views| {
        report_reservation(&reservation, views);
        let mut bytes = Vec::new();
        stdin().lock().take(4097).read_to_end(&mut bytes).unwrap();
        assert!(bytes.len() <= 4096);
        let stopped: Stopped = serde_json::from_slice(&bytes).unwrap();
        assert!(full_id(&stopped.container) && full_id(&stopped.target));
        assert_eq!(Path::new(&stopped.home).parent(), Some(Path::new("/home")));
        let home = peer::open(&stopped.home, OFlags::PATH | OFlags::DIRECTORY)
            .unwrap()
            .metadata()
            .unwrap();
        assert_eq!(home.uid(), request.uid);
        assert_eq!(home.mode() & 0o022, 0);
        let mut plan = fixture_plan(request.uid, reservation.nonce());
        plan.home = stopped.home;
        plan.container_id = stopped.container;
        plan.target.id = stopped.target;
        verify_stopped(&plan, &stopped.instance).unwrap();
        views.verify(&reservation);
        reservation.check_binding(&plan, &stopped.instance);
    });
}
