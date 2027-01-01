//! Observe one managed create callback and close its channel without a permit.
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, StatusCode, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use palladium_firewall_inventory::PodmanSetup;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::{OFlags, fcntl_setfl};
use rustix::net::{SocketFlags, accept_with};
use serde_json::json;
use tokio::net::UnixStream;
use tokio::task::JoinSet;

use crate::linux::managed::{MANAGED, barrier::Barrier, require};
use crate::linux::peer::{self, Identity, Peer, identity};
use crate::linux::protocol::{self, Channel, Frame};
use crate::linux::runtime::Runtime;
use crate::linux::{Engine, Error, ROOT, full_id};

pub(in crate::linux) fn probe_path(uid: u32) -> String {
    format!("{ROOT}/{uid}.podman-probe.sock")
}

struct Listener {
    fd: OwnedFd,
    path: String,
    inode: Identity,
}

impl Listener {
    fn open(uid: u32) -> Result<Self, Error> {
        require(peer::trusted(ROOT)?.is_dir())?;
        let path = probe_path(uid);
        let fd = protocol::listener(&path)?;
        let metadata = fs::symlink_metadata(&path)?;
        require(metadata.uid() == 0 && metadata.file_type().is_socket())?;
        fcntl_setfl(&fd, OFlags::NONBLOCK)?;
        let listener = Self {
            fd,
            path,
            inode: identity(&metadata),
        };
        fs::set_permissions(&listener.path, fs::Permissions::from_mode(0o666))?;
        Ok(listener)
    }

    async fn accept(&self) -> Result<Channel, Error> {
        let listener = self.fd.try_clone()?;
        tokio::task::spawn_blocking(move || {
            let timeout = Timespec {
                tv_sec: 22,
                tv_nsec: 0,
            };
            let mut fd = [PollFd::new(&listener, PollFlags::IN)];
            if poll(&mut fd, Some(&timeout))? == 0 {
                return Err(Error::Closed);
            }
            Channel::open(accept_with(&listener, SocketFlags::CLOEXEC)?)
        })
        .await
        .map_err(|_| Error::Closed)?
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|entry| identity(&entry) == self.inode) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn parent_pid(status: &str) -> Result<u32, Error> {
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix("PPid:")?
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|pid| *pid > 1)
        })
        .ok_or(Error::Peer)
}

// The direct listener is already pinned by the approval. Require the live
// wrapper and its immediate conmon parent to be in that same trusted scope.
fn check_origin(peer: &Peer, setup: &PodmanSetup) -> Result<(), Error> {
    peer.check()?;
    let process = peer.process_path();
    let parent = || parent_pid(&fs::read_to_string(format!("{process}/status"))?);
    let before = parent()?;
    let monitor = format!("/proc/{before}");
    let dir = peer::open(&monitor, OFlags::DIRECTORY | OFlags::PATH)?;
    let expected_group = fs::read_to_string(format!("/proc/{}/cgroup", setup.pid))?;
    let trusted_monitor = peer::trusted("/usr/bin/conmon")?;
    require(
        dir.metadata()?.uid() == setup.uid
            && trusted_monitor.is_file()
            && identity(&fs::metadata(format!("{monitor}/exe"))?) == identity(&trusted_monitor)
            && identity(&fs::metadata(&monitor)?) == identity(&dir.metadata()?)
            && parent()? == before,
    )?;
    if fs::read_to_string(format!("{process}/cgroup"))? != expected_group
        || fs::read_to_string(format!("{monitor}/cgroup"))? != expected_group
    {
        return Err(Error::Placement("managed Podman callback cgroup"));
    }
    peer.check()
}

async fn dispatch(stream: UnixStream, subject: String) -> Result<(), Error> {
    require(full_id(&subject))?;
    let (mut client, connection) = http1::Builder::new()
        .max_headers(64)
        .max_buf_size(32768)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Error::Peer)?;
    let mut driver = JoinSet::new();
    driver.spawn(connection);
    let request = Request::post(format!("/v5.4.2/libpod/containers/{subject}/start"))
        .header("Host", "localhost")
        .header("Connection", "close")
        .header("Content-Length", "0")
        .body(Full::new(Bytes::new()))
        .map_err(|_| Error::Peer)?;
    let reply = client
        .send_request(request)
        .await
        .map_err(|_| Error::Peer)?;
    let exact = |key: &str, value: &str| {
        reply
            .headers()
            .get_all(key)
            .iter()
            .map(|value| value.as_bytes())
            .eq([value.as_bytes()])
    };
    require(
        reply.status() == StatusCode::INTERNAL_SERVER_ERROR
            && exact("libpod-api-version", "5.4.2")
            && exact("server", "Libpod/5.4.2 (linux)"),
    )?;
    Limited::new(reply.into_body(), 8192)
        .collect()
        .await
        .map_err(|_| Error::Peer)?;
    Ok(())
}

pub(super) async fn run(
    setup: &PodmanSetup,
    subject: &str,
    evidence: [u8; 32],
    barrier: &Barrier,
    stream: UnixStream,
    verify: impl Fn() -> Result<(), Error>,
) -> Result<(), Error> {
    let attempt = barrier.callback_probe()?;
    attempt.fresh()?;
    let bytes = json!({
        "version": 1, "kind": "podman-callback-probe", "inhibited": true,
        "owner_uid": setup.uid, "container_id": subject, "approval_sha256": evidence,
    })
    .to_string();
    let record = attempt.persist_checked(bytes.as_bytes(), &verify)?;
    let listener = Listener::open(setup.uid)?;
    let recheck = || {
        attempt.verify(&record, bytes.as_bytes())?;
        verify()
    };
    recheck()?;
    let mut request = JoinSet::new();
    request.spawn(dispatch(stream, subject.to_owned()));
    let channel = listener.accept().await?;
    let peer = Peer::for_wrapper(&channel, setup.uid, MANAGED)?;
    check_origin(&peer, setup)?;
    let expected = Runtime {
        engine: Engine::Podman,
        uid: setup.uid,
        home: &setup.home,
        id: subject,
    };
    let Frame::Create { id, bundle } = channel.receive()? else {
        return Err(Error::Approval);
    };
    require(id == subject && bundle == expected.bundle())?;
    recheck()?;
    check_origin(&peer, setup)?;
    drop(channel);
    request
        .join_next()
        .await
        .ok_or(Error::Closed)?
        .map_err(|_| Error::Closed)??;
    recheck()?;
    writeln!(
        io::stdout().lock(),
        "Observed the managed Podman create callback and refused execution."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_requires_an_actual_kernel_parent_id() {
        assert_eq!(parent_pid("Name:\tconmon\nPPid:\t37\n").unwrap(), 37);
        assert!(parent_pid("PPid:\t1\n").is_err());
        assert!(parent_pid("Ppid:\t37\n").is_err());
    }
}
