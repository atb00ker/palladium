mod init;
mod mounts;
pub(super) mod shared;
mod stopped;

use std::fs::{File, read_dir};
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::process::Stdio;

use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    sendmsg, socketpair,
};

use crate::linux::ROOT;
use crate::linux::netns_probe::present::mounts::{MountMode, MountProof};
use crate::linux::netns_probe::reservation::{Reservation, Supervisor};
use crate::linux::netns_probe::{
    ProbeChild, Process, Request, construct, file_id, members, opt_in, peer, trusted_command,
    verify_kernel_owner,
};
use shared::{HELPER, ROLE, deadline, receive, signal};

fn open_owner_path(process: &Process, path: &str) -> File {
    let root = process.file("root", OFlags::PATH | OFlags::DIRECTORY);
    openat2(
        root,
        path.strip_prefix('/').unwrap(),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .expect("Expected the fresh reservation in the keeper's existing mount view")
    .into()
}

fn verify_placement(process: &Process, host: &Process, source: u32, destination: u32) {
    assert_eq!(file_id(&process.ns("net")), file_id(&host.ns("net")));
    assert_eq!(file_id(&process.ns("cgroup")), file_id(&host.ns("cgroup")));
    assert_eq!(process.text("cgroup"), host.text("cgroup"));
    let mut descriptors: Vec<u32> = read_dir(format!("{}/fd", process.path))
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_str()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    descriptors.sort_unstable();
    let mut expected = [0, 1, 2, source, destination];
    expected.sort_unstable();
    assert_eq!(descriptors, expected);
}

#[test]
#[ignore = "requires a disposable QEMU guest, private keeper and trusted test presenter"]
fn present_retained_namespace() {
    present(MountMode::Private, |_, reservation, _| {
        reservation.check_exclusive_binding()
    });
}

struct Presented<'a> {
    host: &'a Process,
    keeper: &'a Process,
    user: &'a File,
    mount: &'a File,
    network: &'a File,
    placeholder: &'a File,
    mode: MountMode,
    proof: MountProof,
}

impl Presented<'_> {
    #[track_caller]
    fn verify(&self, reservation: &Reservation<'_>) {
        self.verify_view(reservation);
        let network = file_id(self.network);
        let unexpected = members(network).unwrap();
        // Only on refusal, report a bounded follow-up observation. The task
        // can exit or change namespace between the two observations.
        let mut sample = Vec::new();
        for (pid, tid) in unexpected.iter().take(4) {
            let task = format!("/proc/{pid}/task/{tid}");
            let identity = |entry| {
                std::fs::metadata(format!("{task}/{entry}"))
                    .ok()
                    .map(|m| peer::identity(&m))
            };
            let binary = identity("exe");
            let role = [
                "/usr/bin/podman",
                "/usr/bin/conmon",
                "/usr/bin/crun",
                crate::linux::WRAPPER,
            ]
            .into_iter()
            .find(|path| peer::trusted(path).is_ok_and(|m| Some(peer::identity(&m)) == binary));
            let still_present = identity("ns/net") == Some(network);
            sample.push(format!(
                "pid={pid} tid={tid} exe={binary:?} role={role:?} still_present={still_present}"
            ));
        }
        assert!(
            unexpected.is_empty(),
            "Expected an empty reserved namespace, found {sample:?}"
        );
    }

    fn verify_view(&self, reservation: &Reservation<'_>) {
        let path = reservation.path();
        assert_eq!(
            file_id(&open_owner_path(self.keeper, &path)),
            file_id(self.network)
        );
        let unchanged = peer::open(&path, OFlags::RDONLY | OFlags::NONBLOCK).unwrap();
        reservation.verify_placeholder(&unchanged).unwrap();
        assert_eq!(
            self.mode
                .prove((self.host, &unchanged), (self.keeper, self.placeholder)),
            self.proof
        );
        assert_eq!(file_id(&self.keeper.ns("user")), file_id(self.user));
        assert_eq!(file_id(&self.keeper.ns("mnt")), file_id(self.mount));
        self.keeper.check();
    }
}

fn present(mode: MountMode, finish: impl FnOnce(&Request, Reservation<'_>, &Presented<'_>)) {
    let request = opt_in();
    let host = Process::pin(std::process::id());
    let keeper = Process::pin(request.keeper);
    keeper.verify_ids(&request);
    let user = keeper.ns("user");
    let mount = keeper.ns("mnt");
    let host_mount = file_id(&host.ns("mnt"));
    assert_ne!(file_id(&mount), host_mount);
    verify_kernel_owner("mnt", request.keeper, &mount, &user);

    for ancestor in ["/", "/run", ROOT] {
        let metadata = peer::trusted(ancestor).unwrap();
        assert!(metadata.is_dir() && metadata.gid() == 0);
    }
    let root = peer::open(ROOT, OFlags::RDONLY | OFlags::DIRECTORY).unwrap();
    let supervisor = Supervisor::host_root(&root);
    let reservation = Reservation::allocate(&supervisor, request.uid).unwrap();
    let path = reservation.path();
    let original = open_owner_path(&keeper, &path);
    let host_placeholder = peer::open(&path, OFlags::RDONLY | OFlags::NONBLOCK).unwrap();
    reservation.verify_placeholder(&original).unwrap();
    reservation.verify_placeholder(&host_placeholder).unwrap();
    let proof = mode.prove((&host, &host_placeholder), (&keeper, &original));
    let network = construct(&request, &host, &keeper, &user);

    let metadata = peer::trusted(HELPER).unwrap();
    assert!(metadata.is_file() && metadata.gid() == 0);
    assert_eq!(metadata.mode() & 0o7777, 0o700);
    let (parent, child) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    deadline(&parent);
    let mut presenter = ProbeChild(
        trusted_command(HELPER)
            .args([ROLE, &request.uid.to_string()])
            .stdin(Stdio::from(child))
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let process = Process::pin(presenter.0.id());
    let handles = [user.as_fd(), mount.as_fd(), network.as_fd()];
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut control = SendAncillaryBuffer::new(&mut storage);
    assert!(control.push(SendAncillaryMessage::ScmRights(&handles)));
    let nonce = reservation.nonce();
    assert_eq!(
        sendmsg(
            &parent,
            &[IoSlice::new(&nonce)],
            &mut control,
            SendFlags::NOSIGNAL
        )
        .unwrap(),
        nonce.len()
    );

    assert_eq!(receive::<1>(&parent), *b"u");
    process.verify_ids(&request);
    process.verify_empty_groups();
    assert_eq!(
        peer::identity(&process.file("exe", OFlags::PATH).metadata().unwrap()),
        peer::identity(&metadata)
    );
    assert_eq!(file_id(&process.ns("user")), file_id(&user));
    assert_eq!(file_id(&process.ns("mnt")), host_mount);
    process.check();
    signal(&parent, b"v");

    let ready = receive::<8>(&parent);
    let source = u32::from_ne_bytes(ready[..4].try_into().unwrap());
    let destination = u32::from_ne_bytes(ready[4..].try_into().unwrap());
    assert!(source > 2 && destination > 2 && source != destination);
    let source_fd = process.file(&format!("fd/{source}"), OFlags::PATH);
    let destination_fd = process.file(&format!("fd/{destination}"), OFlags::PATH);
    assert_eq!(file_id(&source_fd), file_id(&network));
    reservation.verify_placeholder(&destination_fd).unwrap();
    assert_eq!(file_id(&process.ns("user")), file_id(&user));
    assert_eq!(file_id(&process.ns("mnt")), file_id(&mount));
    verify_placement(&process, &host, source, destination);
    process.verify_ids(&request);
    process.verify_empty_groups();
    assert_eq!(file_id(&keeper.ns("user")), file_id(&user));
    assert_eq!(file_id(&keeper.ns("mnt")), file_id(&mount));
    let current_host = peer::open(&path, OFlags::RDONLY | OFlags::NONBLOCK).unwrap();
    reservation.verify_placeholder(&current_host).unwrap();
    assert_eq!(
        mode.prove((&host, &current_host), (&keeper, &original)),
        proof
    );
    assert_eq!(
        mode.prove((&host, &current_host), (&process, &destination_fd)),
        proof
    );
    keeper.check();
    process.check();
    signal(&parent, b"m");

    presenter.wait();
    assert!(!process.alive());
    let views = Presented {
        host: &host,
        keeper: &keeper,
        user: &user,
        mount: &mount,
        network: &network,
        placeholder: &original,
        mode,
        proof,
    };
    views.verify(&reservation);
    finish(&request, reservation, &views);
}
