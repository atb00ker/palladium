use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use palladium_firewall::contract::MAX_REQUEST;
use palladium_firewall::contract::v2::{self, ErrorCode, Target, WorkloadKind};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::sessions::new_token;

const INVENTORY_BIN: &str = "/usr/bin/palladium-inventory";
const INVENTORY_CONFIG: &str = "/etc/palladium/firewall-inventory.json";
const WATCH_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Endpoint {
    Online,
    Offline,
}

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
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
                "owner_uid": workload.owner_uid,
                "display_name": workload.display_name,
                "incarnation": self.incarnation(workload),
                "coverage": workload.coverage,
                "reason": workload.reason,
            })
        })
    }

    pub fn verify(&self, target: &Target, incarnation: Option<&str>) -> Result<(), v2::Error> {
        let workload = self.report.workloads.iter().find(|workload| {
            matches!(workload.reason, Reason::FirstPacketUnverified) && workload.target == *target
        });
        if workload.is_some_and(|workload| {
            incarnation.is_some() && self.incarnation(workload).as_deref() == incarnation
        }) {
            Ok(())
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
                report,
            } if valid(&report) => (version, sequence, Arc::new(report)),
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

#[derive(Clone, Default)]
pub struct Inventory(Arc<Mutex<Option<View>>>);

impl Inventory {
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
        loop {
            if Path::new(INVENTORY_CONFIG).exists() {
                if let Err(error) = self.run(INVENTORY_BIN) {
                    tracing::warn!(kind = ?error.kind(), "firewall.inventory.unavailable");
                }
                *self.lock() = None;
            }
            thread::sleep(Duration::from_secs(3));
        }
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
        input.set_read_timeout(Some(WATCH_DEADLINE))?;
        let output: OwnedFd = output.into();
        let mut child = Command::new(program)
            .arg("--stream")
            .stdin(Stdio::null())
            .stdout(Stdio::from(output))
            .stderr(Stdio::null())
            .spawn()?;
        let result = self.receive(&mut stream, BufReader::new(input));
        *self.lock() = None;
        let _ = child.kill();
        let _ = child.wait();
        result
    }

    fn receive(&self, stream: &mut Stream, mut input: impl BufRead) -> io::Result<()> {
        loop {
            let mut line = Vec::new();
            if input
                .by_ref()
                .take(MAX_REQUEST + 1)
                .read_until(b'\n', &mut line)?
                == 0
            {
                return Ok(());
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
        assert!(one.verify(&target, Some(old)).is_ok());
        assert_eq!(
            two.verify(&target, Some(old)).unwrap_err().code,
            ErrorCode::StaleTarget
        );
    }
}
