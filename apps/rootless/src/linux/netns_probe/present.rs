mod shared;

use std::fs::{File, Metadata, read_dir};
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;

use rustix::fs::{AtFlags, Mode, OFlags, ResolveFlags, StatxFlags, openat2, statx};
use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    sendmsg, socketpair,
};

use crate::linux::netns_probe::{
    ProbeChild, Process, construct, file_id, members, opt_in, peer, trusted_command,
    verify_kernel_owner,
};
use shared::{HELPER, ROLE, deadline, receive, signal, target};

fn open_owner_path(process: &Process, path: &str) -> File {
    let root = process.file("root", OFlags::PATH | OFlags::DIRECTORY);
    openat2(
        root,
        path.strip_prefix('/').unwrap(),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .unwrap()
    .into()
}

fn private_mount(process: &Process, file: &File) -> u64 {
    let mount = statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).unwrap();
    assert_ne!(mount.stx_mask & StatxFlags::MNT_ID.bits(), 0);
    let id = mount.stx_mnt_id.to_string();
    let info = process.text("mountinfo");
    let mut rows = info.lines().filter_map(|line| {
        let (fields, _) = line.split_once(" - ").unwrap();
        let mut fields = fields.split_whitespace();
        (fields.next() == Some(id.as_str())).then_some(fields)
    });
    assert!(!rows.next().unwrap().skip(5).any(|field| {
        ["shared:", "master:", "propagate_from:"]
            .iter()
            .any(|prefix| field.starts_with(prefix))
    }));
    assert!(rows.next().is_none());
    mount.stx_mnt_id
}

fn verify_placeholder(metadata: &Metadata) {
    assert!(metadata.is_file() && metadata.uid() == 0 && metadata.gid() == 0);
    assert_eq!(metadata.mode() & 0o7777, 0o444);
    assert_eq!(metadata.nlink(), 1);
}

fn protected_placeholder(path: &str) -> File {
    for directory in Path::new(path).ancestors().skip(1) {
        let metadata = peer::trusted(directory.to_str().unwrap()).unwrap();
        assert!(metadata.is_dir() && metadata.gid() == 0);
    }
    let placeholder = peer::open(path, OFlags::RDONLY | OFlags::NONBLOCK).unwrap();
    verify_placeholder(&placeholder.metadata().unwrap());
    placeholder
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
    let request = opt_in();
    let host = Process::pin(std::process::id());
    let keeper = Process::pin(request.keeper);
    keeper.verify_ids(&request);
    let user = keeper.ns("user");
    let mount = keeper.ns("mnt");
    let host_mount = file_id(&host.ns("mnt"));
    assert_ne!(file_id(&mount), host_mount);
    verify_kernel_owner("mnt", request.keeper, &mount, &user);

    let path = target(request.uid);
    let placeholder = protected_placeholder(&path);
    let original = open_owner_path(&keeper, &path);
    let mount_id = private_mount(&keeper, &original);
    assert_eq!(file_id(&original), file_id(&placeholder));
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
    assert_eq!(
        sendmsg(
            &parent,
            &[IoSlice::new(b"f")],
            &mut control,
            SendFlags::NOSIGNAL
        )
        .unwrap(),
        1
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
    assert_eq!(file_id(&destination_fd), file_id(&placeholder));
    assert_eq!(private_mount(&process, &destination_fd), mount_id);
    assert_eq!(file_id(&process.ns("user")), file_id(&user));
    assert_eq!(file_id(&process.ns("mnt")), file_id(&mount));
    verify_placement(&process, &host, source, destination);
    process.verify_ids(&request);
    process.verify_empty_groups();
    assert_eq!(file_id(&keeper.ns("user")), file_id(&user));
    assert_eq!(file_id(&keeper.ns("mnt")), file_id(&mount));
    keeper.check();
    process.check();
    signal(&parent, b"m");

    presenter.wait();
    assert!(!process.alive());
    assert_eq!(file_id(&open_owner_path(&keeper, &path)), file_id(&network));
    assert!(members(file_id(&network)).unwrap().is_empty());
    let unchanged = peer::trusted(&path).unwrap();
    verify_placeholder(&unchanged);
    assert_eq!(peer::identity(&unchanged), file_id(&placeholder));
    assert_eq!(file_id(&keeper.ns("user")), file_id(&user));
    assert_eq!(file_id(&keeper.ns("mnt")), file_id(&mount));
    keeper.check();
}
