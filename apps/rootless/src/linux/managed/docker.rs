use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags, ResolveFlags, openat, openat2};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use serde::Serialize;

use crate::linux::broker::INVENTORY;
use crate::linux::managed::identity::Ipam;
use crate::linux::managed::{Approval, MANAGED, require};
use crate::linux::peer::{Identity, identity, open, trusted};
use crate::linux::store::read;
use crate::linux::{Error, full_id};

const DOCKER: &str = "/usr/sbin/dockerd";
const KIT: &str = "/usr/bin/rootlesskit";
const TIMEOUT: &str = "/usr/bin/timeout";

fn pid_file(path: &str, uid: u32) -> Result<(File, i32), Error> {
    let file = open(path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let meta = file.metadata()?;
    require(meta.uid() == uid && meta.mode() & 0o022 == 0 && meta.is_file() && meta.nlink() == 1)?;
    let pid = std::str::from_utf8(&read(&file, 32)?)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|pid| *pid > 1)
        .ok_or(Error::Peer)?;
    Ok((file, pid))
}

fn link(proc: &File, name: &str) -> Result<File, Error> {
    Ok(openat(proc, name, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?.into())
}

// Never execute code through an owner mount. Pin descriptors only.
fn visible(root: &File, path: &str) -> Result<File, Error> {
    Ok(openat2(
        root,
        path.strip_prefix('/').ok_or(Error::Peer)?,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?
    .into())
}

fn same(a: &File, b: &File) -> Result<(), Error> {
    require(identity(&a.metadata()?) == identity(&b.metadata()?))
}

fn placement(uid: u32, group: &str) -> bool {
    let prefix = format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/");
    let Some(relative) = group.strip_prefix(&prefix) else {
        return false;
    };
    let relative = relative.strip_prefix("app.slice/").unwrap_or(relative);
    let unit = "palladium-managed-docker.service";
    !relative.contains('\n') && (relative == unit || relative.starts_with(&format!("{unit}/")))
}

struct Process {
    pid: i32,
    pidfd: OwnedFd,
    file: File,
    pidfile: File,
    path: String,
    executable: File,
    group: String,
}

impl Process {
    fn pin(uid: u32, path: String, executable: &str) -> Result<Self, Error> {
        let (pidfile, pid) = pid_file(&path, uid)?;
        let pidfd = pidfd_open(Pid::from_raw(pid).ok_or(Error::Peer)?, PidfdFlags::empty())?;
        let file = open(&format!("/proc/{pid}"), OFlags::PATH | OFlags::DIRECTORY)?;
        let group = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        require(placement(uid, group.trim_end()))?;
        Ok(Self {
            pid,
            pidfd,
            file,
            pidfile,
            path,
            executable: open(executable, OFlags::PATH)?,
            group,
        })
    }

    fn live(&self) -> Result<(), Error> {
        let mut watched = [PollFd::new(&self.pidfd, PollFlags::IN)];
        require(
            poll(
                &mut watched,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )? == 0,
        )
    }

    fn verify(&self, uid: u32, executable: &str) -> Result<(), Error> {
        self.live()?;
        let (pidfile, pid) = pid_file(&self.path, uid)?;
        same(&self.pidfile, &pidfile)?;
        let dir = format!("/proc/{pid}");
        require(
            pid == self.pid
                && self.file.metadata()?.uid() == uid
                && identity(&fs::metadata(&dir)?) == identity(&self.file.metadata()?)
                && fs::read_to_string(format!("{dir}/cgroup"))? == self.group
                && identity(&trusted(executable)?) == identity(&self.executable.metadata()?),
        )?;
        same(&link(&self.file, "exe")?, &self.executable)?;
        self.live()
    }
}

#[derive(Serialize)]
struct Snapshot<'a> {
    version: u8,
    controller: u32,
    ipam: &'a Ipam,
}

pub(super) struct Docker {
    daemon: Process,
    kit: Process,
    socket: File,
    namespaces: [File; 3],
    root: File,
    daemon_store: File,
    store: File,
}

impl Docker {
    pub(super) fn pin(uid: u32, home: &str) -> Result<Self, Error> {
        let runtime = format!("/run/user/{uid}");
        let daemon = Process::pin(uid, format!("{runtime}/docker.pid"), DOCKER)?;
        let kit = Process::pin(
            uid,
            format!("{runtime}/palladium-managed-kit/child_pid"),
            KIT,
        )?;
        let namespaces = [
            link(&daemon.file, "ns/user")?,
            link(&daemon.file, "ns/mnt")?,
            link(&daemon.file, "ns/net")?,
        ];
        let root = link(&daemon.file, "root")?;
        let path = format!("{home}/.local/share/docker");
        let store = open(&path, OFlags::PATH | OFlags::DIRECTORY)?;
        let daemon_store = visible(&root, &path)?;
        same(&store, &daemon_store)?;
        Ok(Self {
            daemon,
            kit,
            namespaces,
            socket: open(&format!("{runtime}/docker.sock"), OFlags::PATH)?,
            root,
            daemon_store,
            store,
        })
    }

    pub(super) fn verify(&self, uid: u32, home: &str, managed: Identity) -> Result<(), Error> {
        self.daemon.verify(uid, DOCKER)?;
        self.kit.verify(uid, KIT)?;
        let meta = self.socket.metadata()?;
        require(
            meta.uid() == uid
                && meta.file_type().is_socket()
                && meta.mode() & 0o002 == 0
                && self.store.metadata()?.uid() == uid
                && self.store.metadata()?.mode() & 0o022 == 0,
        )?;
        same(
            &self.socket,
            &open(&format!("/run/user/{uid}/docker.sock"), OFlags::PATH)?,
        )?;
        let store = format!("{home}/.local/share/docker");
        same(&self.root, &link(&self.daemon.file, "root")?)?;
        same(&self.daemon_store, &visible(&self.root, &store)?)?;
        same(
            &self.store,
            &open(&store, OFlags::PATH | OFlags::DIRECTORY)?,
        )?;
        for (name, original) in ["ns/user", "ns/mnt", "ns/net"]
            .into_iter()
            .zip(&self.namespaces)
        {
            same(original, &link(&self.daemon.file, name)?)?;
            same(original, &link(&self.kit.file, name)?)?;
            require(
                identity(&original.metadata()?)
                    != identity(&fs::metadata(format!("/proc/self/{name}"))?),
            )?;
        }
        require(identity(&visible(&self.root, MANAGED)?.metadata()?) == managed)?;
        self.kit.live()?;
        self.daemon.live()
    }

    pub(super) fn observe(
        &self,
        approval: &Approval,
        gid: u32,
    ) -> Result<Option<(Identity, String)>, Error> {
        #[derive(Serialize)]
        struct Subject<'a> {
            uid: u32,
            gid: u32,
            pid: i32,
            socket: Identity,
            instance: &'a str,
            target: &'a str,
            container: &'a str,
            image_id: &'a str,
            network: &'a str,
            home: &'a str,
            slice: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            snapshot: Option<Snapshot<'a>>,
        }
        let plan = &approval.plan;
        let bytes = serde_json::to_vec(&Subject {
            uid: plan.owner_uid,
            gid,
            pid: self.daemon.pid,
            socket: identity(&self.socket.metadata()?),
            instance: &approval.instance,
            target: &plan.target.id,
            container: &plan.container_id,
            image_id: &approval.image_id,
            network: &approval.network,
            home: &plan.home,
            slice: plan.slice(),
            snapshot: approval.ipam.as_ref().map(|ipam| Snapshot {
                version: approval.version,
                controller: std::process::id(),
                ipam,
            }),
        })
        .map_err(|_| Error::Approval)?;
        require(
            bytes.len() <= 4096 && trusted(TIMEOUT)?.is_file() && trusted(INVENTORY)?.is_file(),
        )?;
        let reply = run_probe(&bytes, approval.ipam.is_some())?;
        reply
            .map(|digest| Ok((identity(&self.store.metadata()?), digest)))
            .transpose()
    }
}

// V2 uses a private, prefilled socketpair on stdin. The request fits in one
// bounded write before spawn. No socket path, inherited output or open writer.
fn run_probe(bytes: &[u8], snapshot: bool) -> Result<Option<String>, Error> {
    let (input, response) = if snapshot {
        let (mut pair, peer) = UnixStream::pair()?;
        pair.set_nonblocking(true)?;
        pair.write_all(bytes)?;
        pair.shutdown(Shutdown::Write)?;
        (Stdio::from(OwnedFd::from(peer)), Some(pair))
    } else {
        (Stdio::piped(), None)
    };
    let mut child = Command::new(TIMEOUT)
        .env_clear()
        .current_dir("/")
        .args([
            "--kill-after=1",
            "18",
            INVENTORY,
            "--verify-inhibited-docker",
        ])
        .stdin(input)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child.stdin.take().map(|mut pipe| pipe.write_all(bytes));
    let status = child.wait()?;
    if !status.success() || !matches!((sent, &response), (Some(Ok(())), None) | (None, Some(_))) {
        return Err(Error::RecoveryBinding);
    }
    response.map(read_digest).transpose()
}

fn read_digest(stream: UnixStream) -> Result<String, Error> {
    // The verified process has exited. Require immediate EOF after the
    // fixed-size digest, including when a descriptor outlives the process.
    let mut digest = String::new();
    stream
        .take(65)
        .read_to_string(&mut digest)
        .map_err(|_| Error::RecoveryBinding)?;
    if !full_id(&digest) {
        return Err(Error::RecoveryBinding);
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn snapshot_request_matches_the_shared_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../inventory/tests/fixtures/docker-snapshot.json"
        ))
        .unwrap();
        let ipam: Ipam = serde_json::from_value(fixture["ipam"].clone()).unwrap();
        let request = Snapshot {
            version: 2,
            controller: 123,
            ipam: &ipam,
        };
        assert_eq!(serde_json::to_value(request).unwrap(), fixture);
    }

    #[test]
    fn accept_only_a_complete_digest_followed_by_eof() {
        fn reply(bytes: &[u8], close: bool) -> Result<String, Error> {
            let (pair, mut peer) = UnixStream::pair().unwrap();
            pair.set_nonblocking(true).unwrap();
            peer.write_all(bytes).unwrap();
            if close {
                peer.shutdown(Shutdown::Write).unwrap();
            }
            read_digest(pair)
        }
        let exact = "a".repeat(64);
        assert_eq!(reply(exact.as_bytes(), true).unwrap(), exact);
        assert!(reply(exact.as_bytes(), false).is_err());
        for bytes in [
            vec![],
            vec![b'a'; 63],
            vec![b'a'; 65],
            vec![b'F'; 64],
            vec![0xff; 64],
        ] {
            assert!(reply(&bytes, true).is_err());
        }
    }

    #[test]
    fn store_must_remain_the_same_directory_in_both_views() {
        let dir = std::env::temp_dir().join(format!("palladium-store-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let root = File::open(&dir).unwrap();
        let store = dir.join("docker");
        fs::create_dir(&store).unwrap();
        let held = visible(&root, "/docker").unwrap();
        same(&held, &File::open(&store).unwrap()).unwrap();
        fs::rename(&store, dir.join("original")).unwrap();
        symlink("original", &store).unwrap();
        assert!(visible(&root, "/docker").is_err());
        assert!(visible(&root, "/../").is_err());
        fs::remove_file(&store).unwrap();
        fs::create_dir(&store).unwrap();
        assert!(same(&held, &visible(&root, "/docker").unwrap()).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn require_exact_service_under_selected_owner() {
        let path = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/palladium-managed-docker.service";
        assert!(placement(1000, path));
        assert!(placement(1000, &format!("{path}/child")));
        assert!(!placement(1001, path));
        assert!(!placement(1000, &format!("{path}2")));
        assert!(!placement(1000, &path.replace("app.slice", "other.slice")));
    }
}
