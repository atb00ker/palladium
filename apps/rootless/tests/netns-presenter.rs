//! Single-threaded helper for the ignored disposable QEMU presentation test.

#[cfg(target_os = "linux")]
#[path = "../src/linux/netns_probe/present/shared.rs"]
mod shared;

#[cfg(target_os = "linux")]
fn main() {
    use std::fs::{File, read_dir};
    use std::io::{IoSliceMut, stdin};
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;

    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, fstatfs, open, openat2};
    use rustix::mount::mount_bind;
    use rustix::net::sockopt::socket_peercred;
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};
    use rustix::process::{Gid, Uid, fchdir, geteuid, getppid, getuid};
    use rustix::thread::{
        LinkNameSpaceType, move_into_link_name_space, set_thread_groups, set_thread_res_gid,
        set_thread_res_uid,
    };

    use shared::{HELPER, ROLE, deadline, receive, signal, target};

    let args: Vec<_> = std::env::args().collect();
    let [helper, role, uid] = args.as_slice() else {
        return;
    };
    if helper != HELPER || role != ROLE {
        return;
    }
    let uid: u32 = uid.parse().unwrap();
    assert!(!matches!(uid, 0 | 65534 | u32::MAX));
    assert!(getuid().is_root() && geteuid().is_root());
    assert_eq!(read_dir("/proc/self/task").unwrap().count(), 1);
    let socket = stdin();
    let peer = socket_peercred(&socket).unwrap();
    assert_eq!(Some(peer.pid), getppid());
    assert!(peer.uid.is_root());
    deadline(&socket);

    let open_fixed = |path, flags| {
        openat2(
            CWD,
            path,
            flags | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .unwrap()
    };
    let marker = File::from(open_fixed(
        "/run/palladium-rootless/netns-diagnostic.json",
        OFlags::PATH,
    ));
    let metadata = marker.metadata().unwrap();
    assert!(metadata.is_file() && metadata.uid() == 0 && metadata.gid() == 0);
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.nlink(), 1);
    drop(marker);
    let virt = "/usr/bin/systemd-detect-virt";
    let metadata = File::from(open_fixed(virt, OFlags::PATH))
        .metadata()
        .unwrap();
    assert!(metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0);
    let guest = Command::new(virt).env_clear().arg("--vm").output().unwrap();
    assert!(guest.status.success() && guest.stdout == b"qemu\n");

    let proc = open(
        "/proc/self",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    assert_eq!(i128::from(fstatfs(&proc).unwrap().f_type), 0x9fa0);
    let mut buffer = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
    let mut control = RecvAncillaryBuffer::new(&mut buffer);
    let mut nonce = [0; 16];
    let frame = recvmsg(
        &socket,
        &mut [IoSliceMut::new(&mut nonce)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )
    .unwrap();
    assert_eq!(frame.bytes, nonce.len());
    assert_ne!(nonce, [0; 16]);
    assert!(
        !frame
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    );
    let mut messages = control.drain();
    let Some(RecvAncillaryMessage::ScmRights(mut rights)) = messages.next() else {
        panic!("Missing pinned namespace handles");
    };
    let (user, mount, network) = (
        rights.next().unwrap(),
        rights.next().unwrap(),
        rights.next().unwrap(),
    );
    assert!(rights.next().is_none() && messages.next().is_none());

    set_thread_groups(&[]).unwrap();
    move_into_link_name_space(user.as_fd(), Some(LinkNameSpaceType::User)).unwrap();
    drop(user);
    set_thread_res_gid(Gid::ROOT, Gid::ROOT, Gid::ROOT).unwrap();
    set_thread_res_uid(Uid::ROOT, Uid::ROOT, Uid::ROOT).unwrap();
    signal(&socket, b"u");
    assert_eq!(receive::<1>(&socket), *b"v");

    move_into_link_name_space(mount.as_fd(), Some(LinkNameSpaceType::Mount)).unwrap();
    drop(mount);
    let destination = open_fixed(&target(uid, nonce), OFlags::PATH);
    // Both mount operands resolve through procfs pinned in the host view.
    fchdir(&proc).unwrap();
    drop(proc);
    let source = network.as_raw_fd();
    let target = destination.as_raw_fd();
    let mut ready = [0; 8];
    ready[..4].copy_from_slice(&source.to_ne_bytes());
    ready[4..].copy_from_slice(&target.to_ne_bytes());
    signal(&socket, &ready);
    assert_eq!(receive::<1>(&socket), *b"m");
    mount_bind(format!("fd/{source}"), format!("fd/{target}")).unwrap();
}

#[cfg(not(target_os = "linux"))]
fn main() {}
