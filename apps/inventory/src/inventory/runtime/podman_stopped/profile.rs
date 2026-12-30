//! Private stopped-profile observation. The caller retains the original listener,
//! socket and parent descriptors. A match grants no admission or provenance.
mod fields;
mod pins;
mod preflight;
#[cfg(test)]
mod tests;

use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::{Duration, Instant};

use hyper::HeaderMap;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::Deserialize;

use crate::inventory::config::{Config, Instance, Runtime, full_id, identifier};
use crate::inventory::endpoint::{Endpoint, SocketIdentity};
use crate::inventory::runtime::podman_stopped::listener::Listener;
use crate::inventory::runtime::podman_stopped::profile::pins::Pins;
use crate::inventory::runtime::podman_stopped::profile::preflight::Approval;
use crate::inventory::runtime::podman_stopped::{
    NATIVE_LIST, Named, VERSION, binding_matches, host_root,
};
use crate::inventory::runtime::{MAX_INSPECT_BYTES, SNAPSHOT_LIMIT};
use crate::inventory::verify::select;
use crate::inventory::{CONFIG, Scope, StoppedBinding};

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
struct Setup {
    uid: u32,
    gid: u32,
    pid: i32,
    socket: SocketIdentity,
    parent: [u64; 2],
    instance: String,
    image_id: String,
    home: String,
    slice: String,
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
        let pins = Pins::pin(self)?;
        let configured = || self.select(Config::read(Path::new(CONFIG))?, &probe);
        let approved = configured()?;
        let listener = Listener::pin(self.uid, self.gid, self.pid)?;
        let endpoint = Endpoint::pin(&approved)?;
        let check = || {
            if let Check::Empty(approval) = &probe {
                approval.check()?;
            }
            pins.check(self, &listener)?;
            require(
                endpoint.identity_for(self.scope())? == self.socket
                    && Endpoint::pin(&approved)?.identity_for(self.scope())? == self.socket,
            )?;
            listener.verify_socket(&approved.socket, self.socket)
        };

        let get = async |path: &str| {
            check()?;
            let body = endpoint
                .get_checked(
                    path,
                    MAX_INSPECT_BYTES,
                    |peer| listener.verify_peer(peer),
                    headers,
                )
                .await?;
            check()?;
            io::Result::Ok(body)
        };
        let info = "/v5.4.2/libpod/info";
        match probe {
            Check::Stopped(subject) => {
                let defaults = fields::info(self, &get(info).await?, 1)?;
                fields::list(subject, &get(NATIVE_LIST).await?)?;
                let path = format!("/v5.4.2/libpod/containers/{}/json", subject.container);
                fields::inspect(subject, &defaults, &get(&path).await?)?;
            }
            Check::Empty(approval) => {
                let defaults = fields::info(self, &get(info).await?, 0)?;
                preflight::empty(&get(NATIVE_LIST).await?)?;
                let path = format!("/v5.4.2/libpod/images/{}/json", self.image_id);
                approval.image(&get(&path).await?)?;
                approval.image(&get(&path).await?)?;
                preflight::empty(&get(NATIVE_LIST).await?)?;
                require(fields::info(self, &get(info).await?, 0)? == defaults)?;
            }
        }
        require(approved.same_configuration(&configured()?))?;
        check()
    }
}

pub(in crate::inventory) async fn verify() -> io::Result<()> {
    host_root()?;
    let request = read_request(io::stdin())?;
    tokio::time::timeout(
        SNAPSHOT_LIMIT,
        request.validate()?.observe(Check::Stopped(&request)),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

pub(in crate::inventory) async fn preflight() -> io::Result<()> {
    host_root()?;
    let approval = Approval::read(io::stdin())?;
    tokio::time::timeout(
        SNAPSHOT_LIMIT,
        approval.setup().observe(Check::Empty(&approval)),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}
