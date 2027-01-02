//! Only the opt-in controller can take a connection from a verified empty profile.
//! The parent keeps the source descriptors and owner locks until final readback.
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use rustix::fs::OFlags;
use rustix::process::{Pid, Signal, kill_process_group};
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::time::timeout;

use crate::MAX_INSPECT_BYTES;
use crate::config::{Binding, Config, Instance, full_id, identifier, open};
use crate::digest;
use crate::podman::profile::preflight::Approval;
use crate::podman::profile::{
    Check, PODMAN_FIXTURE_COMMAND, Session, Setup, Subject, fields, require, token,
};
use crate::podman::{Named, host_root};

pub struct Ready<'a> {
    session: Session<'a>,
    defaults: Vec<String>,
}

pub struct Sent<'a>(Ready<'a>);

impl Approval {
    pub fn unbound(&self, bytes: &[u8]) -> io::Result<Instance> {
        self.setup()
            .select(Config::parse(bytes)?, &Check::Empty(self))
    }

    pub async fn prepare<'a>(
        &'a self,
        instance: &'a Instance,
        source: &'a dyn Fn() -> io::Result<()>,
    ) -> io::Result<Ready<'a>> {
        let session = self.pin_session(instance, source)?;
        let defaults = session.empty(self).await?;
        self.check()?;
        Ok(Ready { session, defaults })
    }

    /// Pin a read-only session for verifying an already-created stopped container.
    pub async fn observe_stopped<'a>(
        &'a self,
        instance: &'a Instance,
        source: &'a dyn Fn() -> io::Result<()>,
        expected_defaults: &str,
    ) -> io::Result<Sent<'a>> {
        self.observe(instance, source, expected_defaults, true)
            .await
    }

    /// Reopen a read-only observation after a fixture attempt may have
    /// populated its guarded parent.
    pub async fn observe_fixture_attempt<'a>(
        &'a self,
        instance: &'a Instance,
        source: &'a dyn Fn() -> io::Result<()>,
        expected_defaults: &str,
    ) -> io::Result<Sent<'a>> {
        self.observe(instance, source, expected_defaults, false)
            .await
    }

    async fn observe<'a>(
        &'a self,
        instance: &'a Instance,
        source: &'a dyn Fn() -> io::Result<()>,
        expected_defaults: &str,
        empty_parent: bool,
    ) -> io::Result<Sent<'a>> {
        require(full_id(expected_defaults))?;
        let session = self.pin_session(instance, source)?;
        let check = || {
            if empty_parent {
                session.check()
            } else {
                session.check_custody()
            }
        };
        let info = async || {
            let bytes = session.get_with("/v5.4.2/libpod/info", &check).await?;
            fields::info(session.setup, &bytes, 1)
        };
        let defaults = info().await?;
        require(digest(&defaults)? == expected_defaults)?;
        let image = format!("/v5.4.2/libpod/images/{}/json", session.setup.image_id);
        self.image(&session.get_with(&image, &check).await?)?;
        self.image(&session.get_with(&image, &check).await?)?;
        require(info().await? == defaults)?;
        self.check()?;
        Ok(Sent(Ready { session, defaults }))
    }

    fn pin_session<'a>(
        &'a self,
        instance: &'a Instance,
        source: &'a dyn Fn() -> io::Result<()>,
    ) -> io::Result<Session<'a>> {
        host_root()?;
        self.check()?;
        require(
            instance.same_configuration(
                &self
                    .setup()
                    .select(Config::read(Path::new(crate::CONFIG))?, &Check::Empty(self))?,
            ),
        )?;
        Session::pin(self.setup(), instance, source)
    }
}

impl<'a> Ready<'a> {
    pub fn check(&self) -> io::Result<()> {
        self.session.check()
    }

    pub fn configuration(&self, held: &File) -> io::Result<()> {
        let path = format!(
            "/run/palladium-rootless/{}.podman.conf",
            self.session.setup.uid
        );
        let visible = self
            .session
            .listener
            .visible(Path::new(&path))?
            .metadata()?;
        let original = held.metadata()?;
        require((visible.dev(), visible.ino()) == (original.dev(), original.ino()))
    }

    /// Verify the reserved path in the pinned listener's mount view.
    pub fn reserved_network(&self, path: &Path, identity: [u64; 2]) -> io::Result<()> {
        let visible = self.session.listener.visible(path)?.metadata()?;
        require([visible.dev(), visible.ino()] == identity)
    }

    // Consume this session. There is deliberately no reconnect method on Sent.
    pub async fn connect_once(self) -> io::Result<(Sent<'a>, UnixStream)> {
        self.check()?;
        let stream = self
            .session
            .endpoint
            .connect_checked(|peer| self.session.listener.verify_peer(peer))
            .await?;
        self.check()?;
        Ok((Sent(self), stream))
    }
}

#[derive(Deserialize)]
struct Identity {
    #[serde(rename = "Created")]
    created: String,
    #[serde(rename = "ImageDigest")]
    manifest: Option<String>,
}

impl Sent<'_> {
    pub fn defaults_digest(&self) -> io::Result<String> {
        digest(&self.0.defaults)
    }

    /// The parent cgroup pinned before creating the stopped container.
    pub fn parent(&self) -> &File {
        self.0.session.pins.parent()
    }

    pub fn check(&self) -> io::Result<()> {
        self.0.check()
    }

    pub fn configuration(&self, held: &File) -> io::Result<()> {
        self.0.configuration(held)
    }

    pub fn reserved_network(&self, path: &Path, identity: [u64; 2]) -> io::Result<()> {
        self.0.reserved_network(path, identity)
    }

    /// Check the original listener, configuration and pins while a fixture is live.
    pub fn check_custody(&self) -> io::Result<()> {
        self.0.session.check_custody()
    }

    /// Read the pinned listener namespaces while its session is still valid.
    pub fn listener_namespaces(&self) -> io::Result<[[u64; 2]; 2]> {
        self.check_custody()?;
        self.0.session.listener.namespace_identities()
    }

    /// Open the original verified API endpoint while the fixture parent is empty.
    pub async fn connect_fixture_start(&self) -> io::Result<UnixStream> {
        let session = &self.0.session;
        session.check()?;
        let stream = session
            .endpoint
            .connect_checked(|peer| session.listener.verify_peer(peer))
            .await?;
        session.check()?;
        Ok(stream)
    }

    /// Verify the exact fixture exited cleanly through its approved observation path.
    pub async fn verify_fixture_exit(
        &self,
        container: &str,
        created: &str,
        manifest: &str,
        reservation: Option<(&str, [u64; 2])>,
    ) -> io::Result<()> {
        for _ in 0..10 {
            let state = self
                .fixture_state(container, created, manifest, reservation)
                .await?;
            // Podman can report a completed process as stopped before cleanup.
            if matches!(state["Status"].as_str(), Some("stopped" | "exited")) {
                return require(
                    state["Pid"] == 0
                        && state["Running"] == false
                        && state["ExitCode"] == 0
                        && ["StartedAt", "FinishedAt"]
                            .into_iter()
                            .all(|field| state[field].as_str().is_some_and(valid_created)),
                );
            }
            require(state["Status"] == "running" || state["Status"] == "stopping")?;
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    /// Check the native state without deriving a live PID from the API. Podman
    /// may still report PID zero before Start is acknowledged.
    pub async fn verify_fixture_not_started(
        &self,
        container: &str,
        created: &str,
        manifest: &str,
        pid: u32,
        reservation: Option<(&str, [u64; 2])>,
    ) -> io::Result<()> {
        let state = self
            .fixture_state(container, created, manifest, reservation)
            .await?;
        require(
            matches!(
                state["Status"].as_str(),
                Some("created" | "initialized" | "configured")
            ) && state["Running"] == false
                && (state["Pid"] == 0 || state["Pid"] == pid)
                && state["StartedAt"] == "0001-01-01T00:00:00Z",
        )
    }

    async fn fixture_state(
        &self,
        container: &str,
        created: &str,
        manifest: &str,
        reservation: Option<(&str, [u64; 2])>,
    ) -> io::Result<serde_json::Value> {
        require(full_id(container) && manifest.strip_prefix("sha256:").is_some_and(full_id))?;
        let session = &self.0.session;
        let bytes = if let Some((path, identity)) = reservation {
            session.check_custody()?;
            self.reserved_network(Path::new(path), identity)?;
            let bytes = inspect_local(session.setup, container).await?;
            session.check_custody()?;
            self.reserved_network(Path::new(path), identity)?;
            bytes
        } else {
            let path = format!("/v5.4.2/libpod/containers/{container}/json");
            session
                .get_with(&path, || session.check_custody())
                .await?
                .to_vec()
        };
        require(stopped_identity(&bytes, Some(manifest))? == created)?;
        let row: serde_json::Value = serde_json::from_slice(&bytes)?;
        require(
            row["Id"] == container
                && row["RestartCount"] == 0
                && reservation.is_none_or(|(path, _)| {
                    row["HostConfig"]["NetworkMode"] == format!("ns:{path}")
                }),
        )?;
        Ok(row["State"].clone())
    }

    pub async fn verify_stopped(
        &self,
        container: &str,
        deployment: &str,
        name: &str,
        label: &str,
    ) -> io::Result<(String, String)> {
        self.observe_subject(container, deployment, name, label, None, None)
            .await
    }

    /// Require the originating manifest on both exact stopped observations.
    pub async fn verify_stopped_origin(
        &self,
        container: &str,
        deployment: &str,
        name: &str,
        label: &str,
        manifest: &str,
    ) -> io::Result<(String, String)> {
        require(manifest.strip_prefix("sha256:").is_some_and(full_id))?;
        self.observe_subject(container, deployment, name, label, Some(manifest), None)
            .await
    }

    pub async fn verify_reserved_stopped(
        &self,
        container: &str,
        deployment: &str,
        name: &str,
        label: &str,
        reservation: (&str, [u64; 2]),
        manifest: Option<&str>,
    ) -> io::Result<(String, String)> {
        require(
            manifest.is_none_or(|manifest| manifest.strip_prefix("sha256:").is_some_and(full_id)),
        )?;
        self.observe_subject(
            container,
            deployment,
            name,
            label,
            manifest,
            Some(reservation),
        )
        .await
    }

    async fn observe_subject(
        &self,
        container: &str,
        deployment: &str,
        name: &str,
        label: &str,
        manifest: Option<&str>,
        reservation: Option<(&str, [u64; 2])>,
    ) -> io::Result<(String, String)> {
        require(full_id(container) && identifier(deployment) && identifier(name) && token(label))?;
        let session = &self.0.session;
        let setup = session.setup;
        let expected = Binding {
            deployment: deployment.into(),
            container_id: container.into(),
            compose: None,
        };
        // Compute the expected target without adding a binding to the inventory.
        let target = session.instance.target_id(expected.target_key())?;
        let subject = Subject {
            uid: setup.uid,
            gid: setup.gid,
            pid: setup.pid,
            socket: setup.socket,
            parent: setup.parent,
            instance: setup.instance.clone(),
            target,
            container: container.into(),
            image_id: setup.image_id.clone(),
            name: name.into(),
            home: setup.home.clone(),
            slice: setup.slice.clone(),
            token: label.into(),
        };
        let reserved = || {
            if let Some((path, identity)) = reservation {
                self.0.reserved_network(Path::new(path), identity)?;
            }
            Ok::<(), io::Error>(())
        };
        let mode = reservation.map(|(path, _)| format!("ns:{path}"));
        let sample = async || {
            reserved()?;
            require(session.info(1).await? == self.0.defaults)?;
            let created = if let Some(mode) = &mode {
                fields::list(&subject, &session.get(super::NATIVE_LIST).await?)?;
                let bytes = inspect_local(setup, &subject.container).await?;
                session.check()?;
                fields::inspect(
                    &subject,
                    &self.0.defaults,
                    PODMAN_FIXTURE_COMMAND,
                    mode,
                    &bytes,
                )?;
                stopped_identity(&bytes, manifest)?
            } else {
                let bytes = session
                    .stopped(&subject, &self.0.defaults, PODMAN_FIXTURE_COMMAND)
                    .await?;
                stopped_identity(&bytes, manifest)?
            };
            reserved()?;
            Ok::<_, io::Error>(created)
        };
        let first = sample().await?;
        require(sample().await? == first)?;
        self.check()?;
        Ok((subject.target, first))
    }
}

struct InspectChild(Child);

impl InspectChild {
    fn kill_group(&self) {
        // The group ID remains reserved while its direct child is unreaped.
        if let Some(group) = self
            .0
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .and_then(Pid::from_raw)
        {
            let _ = kill_process_group(group, Signal::KILL);
        }
    }
}

impl Drop for InspectChild {
    fn drop(&mut self) {
        self.kill_group();
    }
}

// Podman inspect can enter the reserved namespace. Use a short-lived owner
// process so the pinned API listener cannot keep a task there after inspection.
async fn inspect_local(setup: &Setup, container: &str) -> io::Result<Vec<u8>> {
    const PODMAN: &str = "/usr/bin/podman";
    require(full_id(container))?;
    let meta = open(Path::new(PODMAN), OFlags::PATH)?.metadata()?;
    require(meta.is_file() && meta.uid() == 0 && meta.gid() == 0 && meta.mode() & 0o022 == 0)?;
    let run = format!("/run/user/{}", setup.uid);
    let child = Command::new(PODMAN)
        .env_clear()
        .env("HOME", &setup.home)
        .env("PATH", "/usr/bin:/usr/sbin")
        .env(
            "CONTAINERS_CONF",
            format!("/run/palladium-rootless/{}.podman.conf", setup.uid),
        )
        .env("XDG_RUNTIME_DIR", &run)
        .env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={run}/bus"))
        .current_dir("/")
        .gid(setup.gid)
        .uid(setup.uid)
        .process_group(0)
        .kill_on_drop(true)
        .args([
            "--remote=false",
            "inspect",
            "--type",
            "container",
            "--",
            container,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut inspect = InspectChild(child);
    let mut bytes = Vec::new();
    let result = timeout(Duration::from_secs(8), async {
        inspect
            .0
            .stdout
            .take()
            .ok_or(io::ErrorKind::InvalidData)?
            .take((MAX_INSPECT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        require(bytes.len() <= MAX_INSPECT_BYTES)?;
        require(inspect.0.wait().await?.success())
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)
    .and_then(|result| result.map_err(|error| error.kind()));
    if let Err(error) = result {
        inspect.kill_group();
        let _ = timeout(Duration::from_secs(1), inspect.0.wait()).await;
        return Err(error.into());
    }
    Ok(local_inspect_row(&bytes)?.to_vec())
}

fn local_inspect_row(bytes: &[u8]) -> io::Result<&[u8]> {
    let array = std::str::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    let row = array
        .trim_matches([' ', '\t', '\r', '\n'])
        .strip_prefix('[')
        .and_then(|array| array.strip_suffix(']'))
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(row.as_bytes())
}

fn stopped_identity(bytes: &[u8], manifest: Option<&str>) -> io::Result<String> {
    let Named(row): Named<Identity> = serde_json::from_slice(bytes)?;
    require(
        valid_created(&row.created)
            && manifest.is_none_or(|expected| row.manifest.as_deref() == Some(expected)),
    )?;
    Ok(row.created)
}

#[test]
fn local_inspect_keeps_duplicate_and_extra_rows_visible_to_the_parser() {
    let valid = br#"[{"Created":"2026-01-01T00:00:00Z"}]"#;
    assert!(stopped_identity(local_inspect_row(valid).unwrap(), None).is_ok());
    for input in [
        br#"[{"Created":"2026-01-01T00:00:00Z","Created":"2026-01-02T00:00:00Z"}]"#.as_slice(),
        br#"[{"Created":"2026-01-01T00:00:00Z"},{"Created":"2026-01-01T00:00:00Z"}]"#,
        b"[]",
    ] {
        assert!(stopped_identity(local_inspect_row(input).unwrap(), None).is_err());
    }
}

#[test]
fn exact_stopped_origin_requires_the_approved_manifest() {
    let manifest = format!("sha256:{}", "a".repeat(64));
    let mut row = serde_json::json!({"Created": "2026-03-04T23:12:34Z"});
    assert!(stopped_identity(row.to_string().as_bytes(), None).is_ok());
    assert!(stopped_identity(row.to_string().as_bytes(), Some(&manifest)).is_err());
    row["ImageDigest"] = serde_json::json!(format!("sha256:{}", "b".repeat(64)));
    assert!(stopped_identity(row.to_string().as_bytes(), Some(&manifest)).is_err());
    row["ImageDigest"] = serde_json::json!(manifest);
    assert!(stopped_identity(row.to_string().as_bytes(), Some(&manifest)).is_ok());
}

// Podman returns an RFC3339 creation timestamp. Retain the exact bytes for
// identity, without parsing into local time or rounding fractional seconds.
fn valid_created(value: &str) -> bool {
    let b = value.as_bytes();
    if !(20..=35).contains(&b.len()) || !value.is_ascii() || value.starts_with("0001-") {
        return false;
    }
    let digits = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    let pair = |s: &[u8], min: u8, max: u8| {
        digits(s) && (min..=max).contains(&((s[0] - b'0') * 10 + s[1] - b'0'))
    };
    if !digits(&b[..4])
        || [b[4], b[7], b[10], b[13], b[16]] != *b"--T::"
        || !pair(&b[5..7], 1, 12)
        || !pair(&b[8..10], 1, 31)
        || !pair(&b[11..13], 0, 23)
        || !pair(&b[14..16], 0, 59)
        || !pair(&b[17..19], 0, 59)
    {
        return false;
    }
    let tail = &b[19..];
    let fraction = if let Some(frac) = tail.strip_suffix(b"Z") {
        frac
    } else if tail.len() >= 6 {
        let (frac, zone) = tail.split_at(tail.len() - 6);
        if !matches!(zone[0], b'+' | b'-')
            || zone[3] != b':'
            || !pair(&zone[1..3], 0, 23)
            || !pair(&zone[4..], 0, 59)
        {
            return false;
        }
        frac
    } else {
        return false;
    };
    fraction.is_empty()
        || ((2..=10).contains(&fraction.len()) && fraction[0] == b'.' && digits(&fraction[1..]))
}

#[test]
fn require_creation_identity_shape() {
    assert!(valid_created("2026-03-04T23:12:34Z"));
    assert!(valid_created("2026-03-04T23:12:34.012345678+00:00"));
    for bad in [
        "",
        "0001-01-01T00:00:00Z",
        "2026-03-04T24:12:34Z",
        "2026-03-04T12:23:34.12",
        "2026-03-04T12:23:34.Z",
    ] {
        assert!(!valid_created(bad));
    }
}
