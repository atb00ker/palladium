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
enum Reason {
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
    eligible_since: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    revision: String,
    endpoints: BTreeMap<String, Endpoint>,
    workloads: Vec<Workload>,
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
    digest(&report.revision)
        && report.endpoints.len() <= 16
        && report.workloads.iter().all(|workload| {
            let endpoint = report.endpoints.get(&workload.instance);
            workload.target.kind == WorkloadKind::Container
                && digest(&workload.target.id)
                && identities.insert(workload.target.id.as_str())
                && workload.display_name.len() <= 256
                && !workload.display_name.chars().any(char::is_control)
                && match (endpoint, workload.coverage, workload.incarnation.as_deref()) {
                    (Some(Endpoint::Online), Coverage::Unsupported, Some(incarnation)) => {
                        digest(incarnation)
                    }
                    (Some(_), Coverage::Offline, None) => true,
                    _ => false,
                }
        })
}

impl Report {
    // A stopped or missing target has no live incarnation. Carry the first
    // continuous sequence across eligible snapshots, never across an outage.
    fn track_bindings(&mut self, previous: Option<&Self>, sequence: u64) {
        let prior: BTreeMap<_, _> = previous
            .into_iter()
            .flat_map(|report| &report.workloads)
            .map(|row| (row.target.id.as_str(), row))
            .collect();
        for row in &mut self.workloads {
            if !matches!(self.endpoints.get(&row.instance), Some(Endpoint::Online))
                || !matches!(
                    (row.reason, &row.incarnation),
                    (Reason::FirstPacketUnverified, Some(_))
                        | (Reason::ContainerStopped | Reason::MissingContainer, None)
                )
            {
                continue;
            }
            row.eligible_since = prior
                .get(row.target.id.as_str())
                .filter(|old| {
                    old.instance == row.instance
                        && old.runtime == row.runtime
                        && old.owner_uid == row.owner_uid
                        && old.incarnation == row.incarnation
                })
                .and_then(|old| old.eligible_since)
                .or(Some(sequence));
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

impl View {
    pub fn revision(&self) -> String {
        format!("{}:{}", self.watcher, self.report.revision)
    }

    fn incarnation(&self, workload: &Workload) -> Option<String> {
        workload
            .incarnation
            .as_ref()
            .map(|incarnation| format!("{}:{incarnation}", self.watcher))
    }

    pub fn workloads(&self) -> impl Iterator<Item = Value> + '_ {
        self.report.workloads.iter().map(|workload| {
            json!({
                "target": workload.target,
                "runtime": workload.runtime,
                "instance": workload.instance,
                "owner_uid": workload.owner_uid,
                "display_name": workload.display_name,
                "incarnation": self.incarnation(workload),
                "coverage": workload.coverage,
                "reason": workload.reason,
            })
        })
    }

    pub fn has_live_binding(&self, target: &Target) -> bool {
        self.report.workloads.iter().any(|workload| {
            workload.target == *target
                && matches!(workload.reason, Reason::FirstPacketUnverified)
                && workload.incarnation.is_some()
        })
    }

    fn eligible_since(&self, target: &Target, incarnation: Option<&str>) -> Option<u64> {
        self.report
            .workloads
            .iter()
            .find(|row| row.target == *target && self.incarnation(row).as_deref() == incarnation)
            .and_then(|row| row.eligible_since)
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
}

impl Stream {
    fn new(watcher: String) -> Self {
        Self {
            watcher: watcher.into(),
            sequence: 0,
            report: None,
        }
    }

    fn ingest(&mut self, frame: Frame, now: Instant) -> io::Result<View> {
        let (version, sequence, report) = match frame {
            Frame::Snapshot {
                version,
                sequence,
                mut report,
            } if valid(&report) => {
                report.track_bindings(self.report.as_deref(), sequence);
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
                    .filter(|report| report.revision == revision)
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
            *self.lock() = Some(view);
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
            revision: "a".repeat(64),
            endpoints: BTreeMap::from([("docker".into(), Endpoint::Online)]),
            workloads: vec![Workload {
                target: target.clone(),
                instance: "docker".into(),
                runtime: Runtime::Docker,
                owner_uid: 0,
                display_name: "Worker".into(),
                incarnation: online.then(|| "b".repeat(64)),
                eligible_since: None,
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
        let incarnation = view.incarnation(&view.report.workloads[0]);
        let binding = view.bind(&target, incarnation.as_deref()).unwrap();
        *self.lock() = Some(view);
        binding
    }

    pub fn snapshot(&self) -> Option<View> {
        self.lock()
            .as_ref()
            .filter(|view| view.seen.elapsed() <= WATCH_DEADLINE)
            .cloned()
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
            input.get_mut().deadline = Instant::now() + WATCH_DEADLINE;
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
            *self.lock() = Some(view);
        }
    }
}

#[cfg(test)]
mod tests {
    pub(super) mod pause;

    use super::*;

    fn snapshot(sequence: u64) -> Frame {
        serde_json::from_value(json!({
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
        }))
        .unwrap()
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
        forged["report"]["workloads"][0]["eligible_since"] = json!(1);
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
