use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Limited};
use hyper::Request;
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustix::fs::OFlags;
use tokio::net::{UnixStream, unix::UCred};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::Scope;
use crate::config::{Instance, open};

const REQUEST_LIMIT: Duration = Duration::from_secs(6);
const HEADER_BYTES: usize = 32 * 1024;

pub type SocketIdentity = (u64, u64, i64, i64);

pub(super) fn socket_identity(meta: &std::fs::Metadata) -> SocketIdentity {
    (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec())
}

pub struct Endpoint<'a> {
    instance: &'a Instance,
    socket: File,
}

impl<'a> Endpoint<'a> {
    pub fn pin(instance: &'a Instance) -> io::Result<Self> {
        let socket = open(&instance.socket, OFlags::PATH)?;
        let metadata = socket.metadata()?;
        if !metadata.file_type().is_socket()
            || metadata.nlink() != 1
            || metadata.uid() != instance.owner_uid
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self { instance, socket })
    }

    pub fn identity(&self) -> io::Result<SocketIdentity> {
        self.identity_for(Scope::Configured)
    }

    pub fn identity_for(&self, scope: Scope) -> io::Result<SocketIdentity> {
        let meta = self.socket.metadata()?;
        if scope != Scope::Configured && meta.mode() & 0o002 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(socket_identity(&meta))
    }

    pub async fn get(&self, path: &str, limit: usize) -> io::Result<Bytes> {
        self.get_with_peer(path, limit, |_| Ok(())).await
    }

    pub async fn get_with_peer(
        &self,
        path: &str,
        limit: usize,
        check_peer: impl FnOnce(UCred) -> io::Result<()>,
    ) -> io::Result<Bytes> {
        self.get_checked(path, limit, check_peer, |_| Ok(())).await
    }

    pub(super) async fn get_checked(
        &self,
        path: &str,
        limit: usize,
        check_peer: impl FnOnce(UCred) -> io::Result<()>,
        check_headers: impl FnOnce(&hyper::HeaderMap) -> io::Result<()>,
    ) -> io::Result<Bytes> {
        timeout(
            REQUEST_LIMIT,
            self.request(path, limit, check_peer, check_headers),
        )
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    pub(crate) async fn connect_checked(
        &self,
        check_peer: impl FnOnce(UCred) -> io::Result<()>,
    ) -> io::Result<UnixStream> {
        // Connect through the pinned socket so a rename cannot redirect this snapshot.
        let stream =
            UnixStream::connect(format!("/proc/self/fd/{}", self.socket.as_raw_fd())).await?;
        let peer = stream.peer_cred()?;
        if peer.uid() != self.instance.owner_uid {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        check_peer(peer)?;
        Ok(stream)
    }

    async fn request(
        &self,
        path: &str,
        limit: usize,
        check_peer: impl FnOnce(UCred) -> io::Result<()>,
        check_headers: impl FnOnce(&hyper::HeaderMap) -> io::Result<()>,
    ) -> io::Result<Bytes> {
        let stream = self.connect_checked(check_peer).await?;
        let (mut client, connection) = http1::Builder::new()
            .max_buf_size(HEADER_BYTES)
            .max_headers(64)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let mut driver = JoinSet::new();
        driver.spawn(connection);
        let request = Request::get(path)
            .header("Host", "localhost")
            .header("Connection", "close")
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)?;
        let reply = client
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        if reply.status() != 200 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        check_headers(reply.headers())?;
        let body = Limited::new(reply.into_body(), limit)
            .collect()
            .await
            .map_err(io::Error::other)?;
        Ok(body.to_bytes())
    }
}
