use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use palladium_firewall::contract::MAX_REQUEST;
use palladium_firewall::contract::v2::{self, ErrorCode, Target, WorkloadKind};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::sessions::new_token;

#[cfg(test)]
pub(crate) mod installed_pause;

const INVENTORY_SOCKET: &str = "/run/palladium-inventory.sock";
const INVENTORY_UNIT: &str = "/usr/lib/systemd/system/palladium-inventory.socket";
const INVENTORY_BIN: &str = "/usr/bin/palladium-inventory";
const INVENTORY_CONFIG: &str = "/etc/palladium/firewall-inventory.json";
const WATCH_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Endpoint {
    Online,
    Offline,
}

#[derive(Clone, Copy, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Runtime {
    Docker,
    Podman,
}

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Coverage {
    Unsupported,
    Offline,
}

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    FirstPacketUnverified,
    ContainerStopped,
    RuntimeOffline,
    MissingContainer,
    RepairBinding,
    Unbound,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workload {
    target: Target,
    instance: String,
    runtime: Runtime,
    owner_uid: u32,
    display_name: String,
    incarnation: Option<String>,
    coverage: Coverage,
    reason: Reason,
    #[serde(skip)]
    observed_since: Option<u64>,
    #[serde(skip)]
    public_incarnation: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    #[serde(rename = "revision")]
    source_revision: String,
    endpoints: BTreeMap<String, Endpoint>,
    workloads: Vec<Workload>,
    #[serde(skip)]
    public_revision: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Frame {
    Snapshot {
        version: u8,
        sequence: u64,
        report: Report,
    },
    Heartbeat {
        version: u8,
        sequence: u64,
        revision: String,
    },
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid(report: &Report) -> bool {
    let mut identities = BTreeSet::new();
    digest(&report.source_revision)
        && report.endpoints.len() <= 16
        && report.workloads.iter().all(|workload| {
            let state = (
                report.endpoints.get(&workload.instance),
                workload.coverage,
                workload.incarnation.as_deref(),
                workload.reason,
            );
            workload.target.kind == WorkloadKind::Container
                && digest(&workload.target.id)
                && identities.insert(workload.target.id.as_str())
                && workload.display_name.len() <= 256
                && !workload.display_name.chars().any(char::is_control)
                && match state {
                    (
                        Some(Endpoint::Online),
                        Coverage::Unsupported,
                        Some(incarnation),
                        Reason::FirstPacketUnverified | Reason::Unbound,
                    ) => digest(incarnation),
                    (
                        Some(Endpoint::Online),
                        Coverage::Offline,
                        None,
                        Reason::ContainerStopped
                        | Reason::MissingContainer
                        | Reason::RepairBinding
                        | Reason::Unbound,
                    )
                    | (Some(Endpoint::Offline), Coverage::Offline, None, Reason::RuntimeOffline) => true,
                    _ => false,
                }
        })
}

impl Report {
    // The same producer revision can return after an interruption.
    fn track_observations(&mut self, previous: Option<&Self>, watcher: &str, sequence: u64) {
        self.public_revision = previous
            .filter(|report| report.source_revision == self.source_revision)
            .map_or_else(
                || observation_token(watcher, &self.source_revision, sequence),
                |report| report.public_revision.clone(),
            );
        let prior: BTreeMap<_, _> = previous
            .into_iter()
            .flat_map(|report| &report.workloads)
            .map(|row| (row.target.id.as_str(), row))
            .collect();
        for row in &mut self.workloads {
            if !matches!(self.endpoints.get(&row.instance), Some(Endpoint::Online))
                || !matches!(
                    (row.reason, &row.incarnation),
                    (Reason::FirstPacketUnverified | Reason::Unbound, Some(_))
                        | (Reason::ContainerStopped | Reason::MissingContainer, None)
                )
            {
                continue;
            }
            let observed_since = prior
                .get(row.target.id.as_str())
                .filter(|old| {
                    old.instance == row.instance
                        && old.runtime == row.runtime
                        && old.owner_uid == row.owner_uid
                        && old.incarnation == row.incarnation
                        && matches!(old.reason, Reason::Unbound)
                            == matches!(row.reason, Reason::Unbound)
                })
                .and_then(|old| old.observed_since)
                .unwrap_or(sequence);
            row.observed_since = Some(observed_since);
            row.public_incarnation = row
                .incarnation
                .as_deref()
                .map(|digest| observation_token(watcher, digest, observed_since));
        }
    }
}

#[derive(Clone, Debug)]
pub struct Binding {
    pub target: Target,
    pub incarnation: Option<String>,
    watcher: Arc<str>,
    eligible_since: u64,
}

impl Binding {
    pub fn current(bindings: &[Self], inventory: &Inventory) -> bool {
        bindings.is_empty()
            || inventory.snapshot().is_some_and(|view| {
                bindings.iter().all(|binding| {
                    binding.watcher == view.watcher
                        && view.eligible_since(&binding.target, binding.incarnation.as_deref())
                            == Some(binding.eligible_since)
                })
            })
    }
}

#[derive(Clone)]
pub struct View {
    watcher: Arc<str>,
    report: Arc<Report>,
    seen: Instant,
}

fn observation_token(watcher: &str, digest: &str, since: u64) -> String {
    // A validated producer digest and a fixed-width sequence preserve the 64-digit suffix.
    format!("{watcher}:{since:016x}{}", &digest[..48])
}

impl View {
    pub fn revision(&self) -> &str {
        &self.report.public_revision
    }

    pub fn workloads(&self) -> impl Iterator<Item = Value> + '_ {
        self.report.workloads.iter().map(|workload| {
            json!({
                "target": workload.target,
                "runtime": workload.runtime,
                "instance": workload.instance,
                "owner_uid": workload.owner_uid,
                "display_name": workload.display_name,
                "incarnation": workload.public_incarnation,
                "coverage": workload.coverage,
                "reason": workload.reason,
            })
        })
    }

    pub fn rule_observation(&self, target: &Target) -> Option<(bool, Reason)> {
        let row = self
            .report
            .workloads
            .iter()
            .find(|row| row.target == *target)?;
        let live = matches!(row.reason, Reason::FirstPacketUnverified) && row.incarnation.is_some();
        Some((live, row.reason))
    }

    fn eligible_since(&self, target: &Target, incarnation: Option<&str>) -> Option<u64> {
        self.report
            .workloads
            .iter()
            .find(|row| {
                row.target == *target
                    && !matches!(row.reason, Reason::Unbound)
                    && row.public_incarnation.as_deref() == incarnation
            })
            .and_then(|row| row.observed_since)
    }

    pub fn bind(&self, target: &Target, incarnation: Option<&str>) -> Result<Binding, v2::Error> {
        if let Some(eligible_since) = self.eligible_since(target, incarnation) {
            Ok(Binding {
                target: target.clone(),
                incarnation: incarnation.map(str::to_owned),
                watcher: Arc::clone(&self.watcher),
                eligible_since,
            })
        } else {
            Err(v2::Error {
                code: ErrorCode::StaleTarget,
                message:
                    "The container binding or incarnation changed. Refresh and review it again."
                        .into(),
            })
        }
    }
}

struct Stream {
    watcher: Arc<str>,
    sequence: u64,
    report: Option<Arc<Report>>,
    seen: Option<Instant>,
}

impl Stream {
    fn new(watcher: String) -> Self {
        Self {
            watcher: watcher.into(),
            sequence: 0,
            report: None,
            seen: None,
        }
    }

    fn ingest(&mut self, frame: Frame, now: Instant) -> io::Result<View> {
        // A buffered frame can arrive here after the last view expired.
        if self.seen.is_some_and(|seen| now - seen > WATCH_DEADLINE) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let (version, sequence, report) = match frame {
            Frame::Snapshot {
                version,
                sequence,
                mut report,
            } if valid(&report) => {
                report.track_observations(self.report.as_deref(), &self.watcher, sequence);
                (version, sequence, Arc::new(report))
            }
            Frame::Heartbeat {
                version,
                sequence,
                revision,
            } => {
                let report = self
                    .report
                    .as_ref()
                    .filter(|report| report.source_revision == revision)
                    .ok_or_else(invalid_frame)?;
                (version, sequence, Arc::clone(report))
            }
            _ => return Err(invalid_frame()),
        };
        if version != 1 || self.sequence.checked_add(1) != Some(sequence) {
            return Err(invalid_frame());
        }
        self.sequence = sequence;
        self.report = Some(Arc::clone(&report));
        self.seen = Some(now);
        Ok(View {
            watcher: Arc::clone(&self.watcher),
            report,
            seen: now,
        })
    }
}

fn invalid_frame() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid container inventory stream",
    )
}

struct TimedInput {
    stream: UnixStream,
    deadline: Instant,
}

impl Read for TimedInput {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "inventory heartbeat timed out",
            ));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buffer)
    }
}

#[derive(Clone, Default)]
pub struct Inventory(Arc<Mutex<Option<View>>>);

impl Inventory {
    #[cfg(test)]
    pub(crate) fn test_stream(&self, watcher: &str) -> impl Fn(Value) + '_ {
        let stream = std::cell::RefCell::new(Stream::new(watcher.into()));
        move |frame| {
            let frame = serde_json::from_value(frame).unwrap();
            let view = stream.borrow_mut().ingest(frame, Instant::now()).unwrap();
            self.publish(view).unwrap();
        }
    }

    #[cfg(test)]
    pub(crate) fn seed_container(&self, watcher: &str, id: &str) -> Binding {
        self.seed_workload(watcher, id, true)
    }

    #[cfg(test)]
    pub(crate) fn seed_workload(&self, watcher: &str, id: &str, online: bool) -> Binding {
        let target = Target {
            kind: WorkloadKind::Container,
            id: id.into(),
        };
        let report = Report {
            source_revision: "a".repeat(64),
            public_revision: String::new(),
            endpoints: BTreeMap::from([("docker".into(), Endpoint::Online)]),
            workloads: vec![Workload {
                target: target.clone(),
                instance: "docker".into(),
                runtime: Runtime::Docker,
                owner_uid: 0,
                display_name: "Worker".into(),
                incarnation: online.then(|| "b".repeat(64)),
                observed_since: None,
                public_incarnation: None,
                coverage: if online {
                    Coverage::Unsupported
                } else {
                    Coverage::Offline
                },
                reason: if online {
                    Reason::FirstPacketUnverified
                } else {
                    Reason::ContainerStopped
                },
            }],
        };
        let view = Stream::new(watcher.into())
            .ingest(
                Frame::Snapshot {
                    version: 1,
                    sequence: 1,
                    report,
                },
                Instant::now(),
            )
            .unwrap();
        let incarnation = view.report.workloads[0].public_incarnation.as_deref();
        let binding = view.bind(&target, incarnation).unwrap();
        *self.lock() = Some(view);
        binding
    }

    pub fn snapshot(&self) -> Option<View> {
        self.lock()
            .as_ref()
            .filter(|view| view.seen.elapsed() <= WATCH_DEADLINE)
            .cloned()
    }

    fn publish(&self, view: View) -> io::Result<()> {
        let mut published = self.lock();
        // The previous view may have expired while this frame waited to publish.
        if published.as_ref().is_some_and(|previous| {
            previous.watcher == view.watcher && previous.seen.elapsed() > WATCH_DEADLINE
        }) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        *published = Some(view);
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<View>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn watch(&self) -> io::Result<()> {
        let mut previous_error = None;
        loop {
            if Path::new(INVENTORY_CONFIG).exists() {
                let error = self.connect().err().map(|error| error.kind());
                if error != previous_error
                    && let Some(kind) = error
                {
                    tracing::warn!(?kind, "firewall.inventory.unavailable");
                }
                previous_error = error;
            } else {
                previous_error = None;
            }
            *self.lock() = None;
            thread::sleep(Duration::from_secs(3));
        }
    }

    fn connect(&self) -> io::Result<()> {
        let path = Path::new(INVENTORY_SOCKET);
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && !Path::new(INVENTORY_UNIT).exists() =>
            {
                return self.run(INVENTORY_BIN);
            }
            Err(error) => return Err(error),
        };
        let invalid = || io::Error::other("the local inventory socket is not root-only");
        if !metadata.file_type().is_socket() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0
        {
            return Err(invalid());
        }
        let socket = UnixStream::connect(path)?;
        if getsockopt(&socket, PeerCredentials)?.uid() != 0 {
            return Err(invalid());
        }
        let mut stream = Stream::new(new_token()?);
        self.receive(
            &mut stream,
            BufReader::new(TimedInput {
                stream: socket,
                deadline: Instant::now() + WATCH_DEADLINE,
            }),
        )
    }

    fn run(&self, program: impl AsRef<Path>) -> io::Result<()> {
        let program = program.as_ref();
        let executable = std::fs::symlink_metadata(program)?;
        if !executable.is_file() || executable.uid() != 0 || executable.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the inventory executable is not root-owned and protected",
            ));
        }
        let mut stream = Stream::new(new_token()?);
        let (input, output) = UnixStream::pair()?;
        let input = BufReader::new(TimedInput {
            stream: input,
            deadline: Instant::now() + WATCH_DEADLINE,
        });
        let output: OwnedFd = output.into();
        let mut child = Command::new(program)
            .arg("--stream")
            .stdin(Stdio::null())
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .spawn()?;
        let result = self.receive(&mut stream, input);
        *self.lock() = None;
        let _ = child.kill();
        let _ = child.wait();
        result
    }

    fn receive(&self, stream: &mut Stream, mut input: BufReader<TimedInput>) -> io::Result<()> {
        loop {
            input.get_mut().deadline = stream.seen.unwrap_or_else(Instant::now) + WATCH_DEADLINE;
            let mut line = Vec::new();
            if input
                .by_ref()
                .take(MAX_REQUEST + 1)
                .read_until(b'\n', &mut line)?
                == 0
            {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if line.len() as u64 > MAX_REQUEST || !line.ends_with(b"\n") {
                return Err(invalid_frame());
            }
            let frame = serde_json::from_slice(&line).map_err(|_| invalid_frame())?;
            let view = stream.ingest(frame, Instant::now())?;
            self.publish(view)?;
        }
    }
}

#[cfg(test)]
mod tests {
    pub(super) mod pause;

    use super::*;

    fn snapshot(sequence: u64) -> Frame {
        serde_json::from_value(snapshot_json(sequence)).unwrap()
    }

    fn snapshot_json(sequence: u64) -> Value {
        json!({
            "version": 1,
            "sequence": sequence,
            "kind": "snapshot",
            "report": {
                "revision": "a".repeat(64),
                "endpoints": {"docker": "online"},
                "workloads": [{
                    "target": {"kind":"container", "id":"b".repeat(64)},
                    "instance": "docker", "runtime":"docker", "owner_uid": 0,
                    "display_name": "Worker", "incarnation": "c".repeat(64),
                    "coverage": "unsupported", "reason": "first_packet_unverified"
                }]
            }
        })
    }

    #[test]
    fn publishes_only_consistent_workload_states() {
        let online = Some("online");
        let offline = Some("offline");
        let live = "c".repeat(64);
        let running = Some(live.as_str());
        let cases = [
            (
                online,
                "unsupported",
                running,
                "first_packet_unverified",
                true,
            ),
            (online, "unsupported", running, "unbound", true),
            (online, "offline", None, "unbound", true),
            (online, "offline", None, "container_stopped", true),
            (online, "offline", None, "missing_container", true),
            (online, "offline", None, "repair_binding", true),
            (offline, "offline", None, "runtime_offline", true),
            (online, "unsupported", running, "container_stopped", false),
            (online, "unsupported", running, "missing_container", false),
            (online, "unsupported", running, "repair_binding", false),
            (online, "offline", None, "first_packet_unverified", false),
            (online, "offline", None, "runtime_offline", false),
            (online, "offline", running, "unbound", false),
            (online, "unsupported", None, "unbound", false),
            (
                online,
                "unsupported",
                Some("bad"),
                "first_packet_unverified",
                false,
            ),
            (
                offline,
                "unsupported",
                running,
                "first_packet_unverified",
                false,
            ),
            (offline, "offline", None, "container_stopped", false),
            (offline, "offline", None, "unbound", false),
            (None, "offline", None, "runtime_offline", false),
        ];
        let now = Instant::now();
        for runtime in ["docker", "podman"] {
            for (endpoint, coverage, incarnation, reason, accepted) in cases {
                let mut stream = Stream::new("one".into());
                let previous = stream.ingest(snapshot(1), now).unwrap();
                let mut next = snapshot_json(2);
                let report = &mut next["report"];
                report["revision"] = json!("d".repeat(64));
                report["endpoints"] =
                    endpoint.map_or_else(|| json!({}), |endpoint| json!({"docker": endpoint}));
                let row = &mut report["workloads"][0];
                row["runtime"] = json!(runtime);
                row["coverage"] = json!(coverage);
                row["incarnation"] = json!(incarnation);
                row["reason"] = json!(reason);
                let received = stream.ingest(serde_json::from_value(next).unwrap(), now);
                if accepted {
                    let row = received.unwrap().workloads().next().unwrap();
                    assert_eq!(row["runtime"], runtime);
                    assert_eq!(row["coverage"], coverage);
                    assert_eq!(row["reason"], reason);
                    assert_eq!(row["incarnation"].is_string(), incarnation.is_some());
                } else {
                    assert!(
                        received.is_err_and(|error| error.kind() == io::ErrorKind::InvalidData),
                        "{runtime} {endpoint:?} {coverage} {incarnation:?} {reason}"
                    );
                    let still_current = stream
                        .ingest(
                            Frame::Heartbeat {
                                version: 1,
                                sequence: 2,
                                revision: "a".repeat(64),
                            },
                            now,
                        )
                        .unwrap();
                    assert!(Arc::ptr_eq(&previous.report, &still_current.report));
                }
            }
        }
    }

    #[test]
    fn only_interrupted_bindings_expire_on_one_stream() {
        let inventory = Inventory::default();
        let publish = inventory.test_stream("one");
        let row = |id: &str, instance, reason| {
            json!({
                "target": {"kind":"container", "id":id.repeat(64)},
                "instance": instance, "runtime": "podman", "owner_uid": 1201,
                "display_name": "Worker", "incarnation": null, "coverage": "offline", "reason": reason
            })
        };
        let frame = |sequence, revision: &str, primary, reason| {
            json!({
                "version": 1, "sequence": sequence, "kind": "snapshot",
                "report": {
                    "revision": revision.repeat(64), "endpoints": {"primary": primary, "other": "online"},
                    "workloads": [
                        row("a", "primary", reason),
                        row("b", "other", "missing_container"),
                        row("c", "other", "container_stopped")
                    ]
                }
            })
        };
        publish(frame(1, "a", "online", "container_stopped"));
        let bind = |id: &str| {
            let target = Target {
                kind: WorkloadKind::Container,
                id: id.repeat(64),
            };
            inventory.snapshot().unwrap().bind(&target, None).unwrap()
        };
        let first = bind("a");
        let sibling = bind("b");
        let unaffected = bind("c");
        publish(json!({"version":1,"sequence":2,"kind":"heartbeat","revision":"a".repeat(64)}));
        assert!(Binding::current(std::slice::from_ref(&first), &inventory));
        let mut outage = frame(3, "b", "offline", "runtime_offline");
        outage["report"]["workloads"][1]["reason"] = json!("repair_binding");
        publish(outage);
        assert!(!Binding::current(std::slice::from_ref(&first), &inventory));
        assert!(!Binding::current(
            std::slice::from_ref(&sibling),
            &inventory
        ));
        assert!(Binding::current(
            std::slice::from_ref(&unaffected),
            &inventory
        ));
        publish(frame(4, "a", "online", "container_stopped"));
        assert!(!Binding::current(&[first], &inventory));
        assert!(!Binding::current(&[sibling], &inventory));
        let current = [bind("a"), bind("b"), unaffected];
        assert!(Binding::current(&current, &inventory));
        let mut changed = frame(5, "c", "online", "missing_container");
        changed["report"]["workloads"][2]["display_name"] = json!("Renamed");
        publish(changed);
        assert!(Binding::current(&current, &inventory));

        let mut absent = frame(6, "d", "online", "missing_container");
        absent["report"]["workloads"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        publish(absent);
        publish(frame(7, "a", "online", "container_stopped"));
        assert!(!Binding::current(&current, &inventory));
        assert!(Binding::current(&current[1..], &inventory));
        assert!(Binding::current(&[], &inventory));
        let mut forged = frame(8, "a", "online", "container_stopped");
        forged["report"]["workloads"][0]["observed_since"] = json!(1);
        assert!(serde_json::from_value::<Frame>(forged.clone()).is_err());
        forged["report"]["workloads"][0]
            .as_object_mut()
            .unwrap()
            .remove("observed_since");
        forged["report"]["public_revision"] = json!("forged");
        assert!(serde_json::from_value::<Frame>(forged).is_err());
    }

    #[test]
    fn receives_the_inventory_binaries_shared_stream_fixture() {
        let now = Instant::now();
        let mut stream = Stream::new("fixture".into());
        let frames = include_str!("../../../inventory/tests/fixtures/stream-v1.ndjson");
        let snapshots: Vec<_> = frames
            .lines()
            .map(|line| {
                stream
                    .ingest(serde_json::from_str(line).unwrap(), now)
                    .unwrap()
            })
            .collect();
        assert_eq!(snapshots.len(), 3);
        assert_eq!(snapshots[0].revision(), snapshots[1].revision());
        assert_ne!(snapshots[1].revision(), snapshots[2].revision());
        let offline = snapshots[2].workloads().next().unwrap();
        assert_eq!(offline["coverage"], "offline");
        assert!(offline["incarnation"].is_null());
    }

    #[test]
    fn refuses_heartbeat_before_snapshot_or_if_revision_changed() {
        let now = Instant::now();
        let heartbeat = |sequence, revision: &str| Frame::Heartbeat {
            version: 1,
            sequence,
            revision: revision.repeat(64),
        };
        let mut stream = Stream::new("one".into());
        assert!(stream.ingest(heartbeat(1, "a"), now).is_err());
        assert!(stream.ingest(snapshot(1), now).is_ok());
        assert!(stream.ingest(heartbeat(2, "b"), now).is_err());
        assert!(stream.ingest(heartbeat(3, "a"), now).is_err());
        assert!(stream.ingest(heartbeat(2, "a"), now).is_ok());
    }

    #[test]
    fn old_live_incarnations_expire_after_an_observed_interruption() {
        let watcher = "9bbefa8c-73e3-440e-b459-03b3c023498f";
        let frame = |sequence, revision: &str| {
            let row = |id: &str, stamp: &str| {
                json!({
                    "target": {"kind": "container", "id": id.repeat(64)},
                    "instance": "docker", "runtime": "docker", "owner_uid": 0,
                    "display_name": "Worker", "incarnation": stamp.repeat(64),
                    "coverage": "unsupported", "reason": "first_packet_unverified"
                })
            };
            json!({
                "version": 1, "sequence": sequence, "kind": "snapshot",
                "report": {
                    "revision": revision.repeat(64), "endpoints": {"docker": "online"},
                    "workloads": [row("a", "c"), row("b", "d")]
                }
            })
        };
        for outage in ["repair", "metadata change", "unbound"] {
            let inventory = Inventory::default();
            let publish = inventory.test_stream(watcher);
            publish(frame(1, "a"));
            let first = inventory.snapshot().unwrap();
            let mut rows = first.workloads();
            let row = rows.next().unwrap();
            let target = serde_json::from_value(row["target"].clone()).unwrap();
            let old_token = row["incarnation"].as_str().unwrap();
            let pending = first.bind(&target, Some(old_token)).unwrap();
            let sibling = rows.next().unwrap();
            let sibling_target = serde_json::from_value(sibling["target"].clone()).unwrap();
            let sibling_token = sibling["incarnation"].as_str().unwrap();
            assert_ne!(sibling_token, old_token);
            let unaffected = first.bind(&sibling_target, Some(sibling_token)).unwrap();
            let first_revision = first.revision();
            for token in [first_revision, old_token] {
                let (prefix, scoped_digest) = token.split_once(':').unwrap();
                assert_eq!(prefix, watcher);
                assert!(digest(scoped_digest));
            }

            publish(json!({"version":1,"sequence":2,"kind":"heartbeat","revision":"a".repeat(64)}));
            assert_eq!(inventory.snapshot().unwrap().revision(), first_revision);
            publish(frame(3, "a"));
            assert_eq!(inventory.snapshot().unwrap().revision(), first_revision);
            let mut renamed = frame(4, "f");
            renamed["report"]["workloads"][0]["display_name"] = json!("Renamed");
            publish(renamed);
            let renamed = inventory.snapshot().unwrap();
            assert_ne!(renamed.revision(), first_revision);
            assert_eq!(
                renamed.workloads().next().unwrap()["incarnation"],
                old_token
            );
            assert!(Binding::current(std::slice::from_ref(&pending), &inventory));

            let mut interrupted = frame(5, "b");
            let row = &mut interrupted["report"]["workloads"][0];
            match outage {
                "repair" => {
                    row["incarnation"] = Value::Null;
                    row["coverage"] = json!("offline");
                    row["reason"] = json!("repair_binding");
                }
                "metadata change" => row["incarnation"] = json!(format!("{}e", "c".repeat(63))),
                "unbound" => row["reason"] = json!("unbound"),
                _ => unreachable!(),
            }
            publish(interrupted);
            let gap = inventory.snapshot().unwrap();
            assert_eq!(
                gap.bind(&target, Some(old_token)).unwrap_err().code,
                ErrorCode::StaleTarget
            );
            let row = gap.workloads().next().unwrap();
            if outage == "repair" {
                assert!(row["incarnation"].is_null());
            }
            if outage != "metadata change" {
                assert_eq!(
                    gap.bind(&target, row["incarnation"].as_str())
                        .unwrap_err()
                        .code,
                    ErrorCode::StaleTarget
                );
            }
            assert!(!Binding::current(
                std::slice::from_ref(&pending),
                &inventory
            ));

            publish(frame(6, "a"));
            let current = inventory.snapshot().unwrap();
            assert_eq!(
                current.bind(&target, Some(old_token)).unwrap_err().code,
                ErrorCode::StaleTarget,
                "{outage}"
            );
            assert_ne!(current.revision(), first_revision);
            let row = current.workloads().next().unwrap();
            let fresh = current.bind(&target, row["incarnation"].as_str()).unwrap();
            assert!(!Binding::current(&[pending], &inventory));
            assert!(Binding::current(&[fresh, unaffected], &inventory));
            assert_eq!(
                current.workloads().nth(1).unwrap()["incarnation"],
                sibling_token
            );
        }
    }

    #[test]
    fn a_late_frame_cannot_revive_an_expired_view() {
        let now = Instant::now();
        let mut stream = Stream::new("one".into());
        stream.ingest(snapshot(1), now).unwrap();
        let at_deadline = now + WATCH_DEADLINE;
        stream.ingest(snapshot(2), at_deadline).unwrap();
        let late = at_deadline + WATCH_DEADLINE + Duration::from_millis(1);
        let heartbeat = Frame::Heartbeat {
            version: 1,
            sequence: 3,
            revision: "a".repeat(64),
        };
        for frame in [heartbeat, snapshot(3)] {
            assert!(
                stream
                    .ingest(frame, late)
                    .is_err_and(|error| error.kind() == io::ErrorKind::TimedOut)
            );
        }
    }

    #[test]
    fn publication_cannot_replace_an_expired_view_from_the_same_watcher() {
        let received = Instant::now() - Duration::from_secs(1);
        let mut stream = Stream::new("one".into());
        let previous = stream
            .ingest(snapshot(1), received - WATCH_DEADLINE)
            .unwrap();
        let next = stream.ingest(snapshot(2), received).unwrap();
        let inventory = Inventory::default();
        *inventory.lock() = Some(previous);
        assert!(inventory.snapshot().is_none());

        let error = inventory.publish(next).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(inventory.snapshot().is_none());

        let fresh = Stream::new("two".into())
            .ingest(snapshot(1), received)
            .unwrap();
        inventory.publish(fresh).unwrap();
        assert_eq!(inventory.snapshot().unwrap().seen, received);
    }

    #[test]
    fn old_watcher_incarnations_never_authorize_a_replacement() {
        let now = Instant::now();
        let one = Stream::new("one".into()).ingest(snapshot(1), now).unwrap();
        let two = Stream::new("two".into()).ingest(snapshot(1), now).unwrap();
        let row = one.workloads().next().unwrap();
        let target = serde_json::from_value(row["target"].clone()).unwrap();
        let old = row["incarnation"].as_str().unwrap();
        assert!(one.bind(&target, Some(old)).is_ok());
        assert_eq!(
            two.bind(&target, Some(old)).unwrap_err().code,
            ErrorCode::StaleTarget
        );
    }
}
