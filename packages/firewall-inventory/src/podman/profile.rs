//! Private stopped-profile observation. The caller retains the original listener,
//! socket and parent descriptors. A match grants no admission or provenance.
#[cfg(feature = "research-podman-create")]
pub(crate) mod controller;
mod fields;
mod pins;
pub(crate) mod preflight;
#[cfg(test)]
mod tests;

use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::{Duration, Instant};

use hyper::HeaderMap;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::Deserialize;

use crate::config::{Config, Instance, Runtime, full_id, identifier};
use crate::endpoint::{Endpoint, SocketIdentity};
use crate::podman::listener::Listener;
use crate::podman::profile::pins::Pins;
use crate::podman::profile::preflight::Approval;
use crate::podman::{NATIVE_LIST, Named, VERSION, binding_matches, host_root};
use crate::select;
use crate::{CONFIG, Scope, StoppedBinding};
use crate::{MAX_INSPECT_BYTES, SNAPSHOT_LIMIT};

const BASELINE_COMMAND: &[&str] = &["/bin/true"];

#[cfg(feature = "research-podman-create")]
pub const PODMAN_EGRESS_FIXTURE: bool = cfg!(feature = "research-podman-egress");

#[cfg(feature = "research-podman-create")]
pub const PODMAN_FIXTURE_COMMAND: &[&str] = if PODMAN_EGRESS_FIXTURE {
    &[
        "/usr/local/bin/python3",
        "-c",
        include_str!("profile/fixture_egress.py"),
    ]
} else {
    BASELINE_COMMAND
};

const MANAGED: &str = "/usr/lib/palladium/palladium-rootless-managed";
const MAX_REQUEST: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    uid: u32,
    gid: u32,
    pid: i32,
    socket: SocketIdentity,
    parent: [u64; 2],
    instance: String,
    target: String,
    container: String,
    image_id: String,
    name: String,
    home: String,
    slice: String,
    token: String,
}

// The preflight has no container ID yet. Retain the original flat, strict
// Subject request for the stopped-profile verifier.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
    pub socket: SocketIdentity,
    pub parent: [u64; 2],
    pub instance: String,
    pub image_id: String,
    pub home: String,
    pub slice: String,
}

enum Check<'a> {
    Empty(&'a Approval),
    Stopped(&'a Subject),
}

fn require(condition: bool) -> io::Result<()> {
    condition
        .then_some(())
        .ok_or(io::ErrorKind::PermissionDenied.into())
}

fn read_request(input: impl AsFd) -> io::Result<Subject> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buffer = [0; MAX_REQUEST + 1];
    let mut used = 0;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        let wait = Timespec::try_from(remaining).map_err(|_| io::ErrorKind::TimedOut)?;
        let mut reader = [PollFd::new(&input, PollFlags::IN)];
        if poll(&mut reader, Some(&wait))? == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let count = rustix::io::read(&input, &mut buffer[used..])?;
        if count == 0 {
            let Named(subject) = serde_json::from_slice(&buffer[..used])?;
            return Ok(subject);
        }
        used += count;
        require(used <= MAX_REQUEST)?;
    }
}

fn token(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn headers(map: &HeaderMap) -> io::Result<()> {
    require(
        map.get_all("libpod-api-version")
            .iter()
            .map(|value| value.as_bytes())
            .eq([VERSION.as_bytes()])
            && map
                .get_all("server")
                .iter()
                .map(|value| value.as_bytes())
                .eq(["Libpod/5.4.2 (linux)".as_bytes()]),
    )
}

impl Subject {
    fn validate(&self) -> io::Result<Setup> {
        require(identifier(&self.name) && token(&self.token))?;
        let setup = Setup {
            uid: self.uid,
            gid: self.gid,
            pid: self.pid,
            socket: self.socket,
            parent: self.parent,
            instance: self.instance.clone(),
            image_id: self.image_id.clone(),
            home: self.home.clone(),
            slice: self.slice.clone(),
        };
        setup.validate()?;
        Ok(setup)
    }
}

impl Setup {
    fn scope(&self) -> Scope {
        Scope::Rootless(Runtime::Podman, self.uid)
    }

    fn validate(&self) -> io::Result<()> {
        require(
            !matches!(self.uid, 0 | 65534 | u32::MAX)
                && self.pid > 1
                && !matches!(self.gid, 0 | 65534 | u32::MAX)
                && self.socket.1 != 0
                && self.parent[1] != 0
                && full_id(&self.image_id)
                && identifier(&self.instance)
                && self
                    .home
                    .strip_prefix("/home/")
                    .is_some_and(|user| identifier(user) && !matches!(user, "." | ".."))
                && self
                    .slice
                    .strip_prefix("palladium")
                    .and_then(|s| s.strip_suffix(".slice"))
                    .is_some_and(token),
        )
    }

    fn select(&self, config: Config, probe: &Check<'_>) -> io::Result<Instance> {
        require(
            config
                .instances
                .iter()
                .filter(|instance| instance.owner_uid == self.uid)
                .count()
                == 1,
        )?;
        let approved = select(config, self.scope(), &self.instance)?;
        match probe {
            Check::Empty(_) => require(approved.bindings.is_empty())?,
            Check::Stopped(subject) => {
                require(approved.bindings.len() == 1)?;
                binding_matches(
                    &StoppedBinding {
                        scope: self.scope(),
                        instance: &self.instance,
                        target: &subject.target,
                        container: &subject.container,
                    },
                    &approved,
                )?;
            }
        }
        Ok(approved)
    }

    async fn observe(&self, probe: Check<'_>) -> io::Result<()> {
        let configured = || self.select(Config::read(Path::new(CONFIG))?, &probe);
        let approved = configured()?;
        let source = || match probe {
            Check::Empty(approval) => approval.check(),
            Check::Stopped(_) => Ok(()),
        };
        let session = Session::pin(self, &approved, &source)?;
        match probe {
            Check::Stopped(subject) => {
                let defaults = session.info(1).await?;
                session
                    .stopped(subject, &defaults, BASELINE_COMMAND, "pasta")
                    .await?;
            }
            Check::Empty(approval) => {
                session.empty(approval).await?;
            }
        }
        require(approved.same_configuration(&configured()?))?;
        session.check()
    }
}

struct Session<'a> {
    setup: &'a Setup,
    instance: &'a Instance,
    pins: Pins,
    listener: Listener,
    endpoint: Endpoint<'a>,
    source: &'a dyn Fn() -> io::Result<()>,
}

impl<'a> Session<'a> {
    fn pin(
        setup: &'a Setup,
        instance: &'a Instance,
        source: &'a dyn Fn() -> io::Result<()>,
    ) -> io::Result<Self> {
        Ok(Self {
            setup,
            instance,
            source,
            pins: Pins::pin(setup)?,
            listener: Listener::pin(setup.uid, setup.gid, setup.pid)?,
            endpoint: Endpoint::pin(instance)?,
        })
    }

    fn check(&self) -> io::Result<()> {
        self.check_custody()?;
        self.pins.empty_parent()
    }

    fn check_custody(&self) -> io::Result<()> {
        (self.source)()?;
        self.pins.check_custody(self.setup, &self.listener)?;
        require(
            self.endpoint.identity_for(self.setup.scope())? == self.setup.socket
                && Endpoint::pin(self.instance)?.identity_for(self.setup.scope())?
                    == self.setup.socket,
        )?;
        self.listener
            .verify_socket(&self.instance.socket, self.setup.socket)
    }

    async fn get(&self, path: &str) -> io::Result<hyper::body::Bytes> {
        self.get_with(path, || self.check()).await
    }

    async fn get_with(
        &self,
        path: &str,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<hyper::body::Bytes> {
        check()?;
        let body = self
            .endpoint
            .get_checked(
                path,
                MAX_INSPECT_BYTES,
                |peer| self.listener.verify_peer(peer),
                headers,
            )
            .await?;
        check()?;
        Ok(body)
    }

    async fn info(&self, count: u8) -> io::Result<Vec<String>> {
        fields::info(self.setup, &self.get("/v5.4.2/libpod/info").await?, count)
    }

    async fn stopped(
        &self,
        subject: &Subject,
        defaults: &[String],
        command: &[&str],
        network_mode: &str,
    ) -> io::Result<hyper::body::Bytes> {
        fields::list(subject, &self.get(NATIVE_LIST).await?)?;
        let path = format!("/v5.4.2/libpod/containers/{}/json", subject.container);
        let bytes = self.get(&path).await?;
        fields::inspect(subject, defaults, command, network_mode, &bytes)?;
        Ok(bytes)
    }

    async fn verify_image(&self, approval: &Approval) -> io::Result<()> {
        let path = format!("/v5.4.2/libpod/images/{}/json", self.setup.image_id);
        approval.image(&self.get(&path).await?)?;
        approval.image(&self.get(&path).await?)
    }

    async fn empty(&self, approval: &Approval) -> io::Result<Vec<String>> {
        let defaults = self.info(0).await?;
        preflight::empty(&self.get(NATIVE_LIST).await?)?;
        self.verify_image(approval).await?;
        preflight::empty(&self.get(NATIVE_LIST).await?)?;
        require(self.info(0).await? == defaults)?;
        Ok(defaults)
    }
}

pub async fn verify() -> io::Result<()> {
    host_root()?;
    let request = read_request(io::stdin())?;
    tokio::time::timeout(
        SNAPSHOT_LIMIT,
        request.validate()?.observe(Check::Stopped(&request)),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

pub async fn preflight() -> io::Result<()> {
    host_root()?;
    let approval = Approval::read(io::stdin())?;
    tokio::time::timeout(
        SNAPSHOT_LIMIT,
        approval.setup().observe(Check::Empty(&approval)),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}
