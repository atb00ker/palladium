use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Cursor, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use serde_json::{Value, json};

use crate::inventory::fixture_exchange::{
    BASELINE, CHALLENGE_BYTES, Challenge, Producer, same_config, selected,
};
use crate::inventory::fixture_pause::Pause;
use crate::inventory::{Config, Inventory};

const OWNER: u32 = 1201;

struct Lab {
    directory: tempfile::TempDir,
    controller: u32,
    config: Config,
}

fn fixture_config(separator: &str) -> Config {
    let entries: Vec<_> = ["two", "one"]
        .into_iter()
        .map(|instance| {
            json!({
                "id":instance,"runtime":"podman","owner_uid":OWNER,
                "socket":format!("/run/user/{OWNER}{separator}{instance}.sock"),
                "bindings":[{"deployment":"worker","container_id":"a".repeat(64)}]
            })
        })
        .collect();
    Config::parse(&serde_json::to_vec(&json!({"version":1,"instances":entries})).unwrap()).unwrap()
}

impl Lab {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        private(directory.path().join("1201.lock").as_path(), b"");
        private(directory.path().join("1201.generation").as_path(), b"1\n");
        Self {
            directory,
            controller: rustix::process::geteuid().as_raw(),
            config: fixture_config("/"),
        }
    }

    fn writer(&self) -> File {
        let writer = File::open(self.directory.path().join("1201.lock")).unwrap();
        writer.try_lock().unwrap();
        writer
    }

    fn pause(&self) -> Pause {
        Pause::open(self.directory.path(), OWNER, self.controller).unwrap()
    }

    fn producer(&self) -> Producer {
        Producer {
            boot: "9bbefa8c-73e3-440e-b459-03b3c023498f".into(),
            watcher: "a2879a36-3c21-4da3-8901-f2ac8d5bb5ed".into(),
            owner: OWNER,
            config: self.config.clone(),
            config_path: None,
            inventory: Inventory {
                pause: Some(self.pause()),
                ..Inventory::default()
            },
        }
    }

    fn request(&self) -> Challenge {
        let producer = self.producer();
        Challenge {
            version: 1,
            boot: producer.boot,
            watcher: producer.watcher,
            owner: OWNER,
            sources: selected(&self.config, OWNER).unwrap(),
            held: self.pause().held(OWNER).unwrap(),
            flushed: BASELINE,
            nonce: [4; 16],
        }
    }
}

fn private(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn line(request: &Challenge) -> Vec<u8> {
    let mut line = serde_json::to_vec(request).unwrap();
    line.push(b'\n');
    line
}

fn frames(bytes: &[u8]) -> Vec<Value> {
    bytes
        .lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

#[test]
fn config_recheck_refuses_socket_spelling_changes() {
    let expected = fixture_config("/");
    let observed = fixture_config("//");
    assert!(
        expected == observed,
        "Path equality normalizes the socket spelling"
    );
    assert_ne!(
        selected(&expected, OWNER).unwrap(),
        selected(&observed, OWNER).unwrap()
    );
    assert!(!same_config(&expected, &observed));
    assert!(same_config(&expected, &expected));
    let mut reordered = expected.clone();
    reordered.instances.reverse();
    assert!(!same_config(&expected, &reordered));
    reordered.instances.pop();
    assert!(!same_config(&expected, &reordered));
}

#[test]
fn unchanged_offline_report_is_forced_once_with_exact_echo() {
    let lab = Lab::new();
    let _writer = lab.writer();
    let request = lab.request();
    let input = [line(&request), line(&request)].concat();
    let mut output = Vec::new();
    runtime()
        .block_on(lab.producer().exchange(Cursor::new(input), &mut output))
        .unwrap();
    let mut frames = frames(&output);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0]["kind"], "ready");
    assert_eq!(frames[0]["frame"]["sequence"], BASELINE);
    assert_eq!(frames[0]["frame"]["kind"], "snapshot");
    assert_eq!(frames[1]["kind"], "evidence");
    assert_eq!(frames[1]["frame"]["sequence"], BASELINE + 1);
    assert_eq!(frames[1]["frame"]["version"], 1);
    assert_eq!(frames[1]["frame"]["kind"], "snapshot");
    assert_eq!(frames[1]["frame"]["report"], frames[0]["frame"]["report"]);
    assert_eq!(frames[1]["echo"], serde_json::to_value(request).unwrap());
    for (entry, inode) in [("directory", 11), ("lock", 12), ("marker", 13)] {
        frames[1]["echo"]["held"][entry] = json!([7, inode]);
    }
    let fixture = include_bytes!("../../../tests/fixtures/private-pause.ndjson");
    assert_eq!(frames, self::frames(fixture));
}

#[test]
fn malformed_or_mismatched_challenges_get_no_evidence() {
    let lab = Lab::new();
    let _writer = lab.writer();
    let request = lab.request();
    let mut inputs = Vec::new();
    for (field, value) in [
        ("version", json!(2)),
        ("boot", json!("old-boot")),
        ("watcher", json!("old-connection")),
        ("owner", json!(1202)),
        ("flushed", json!(0)),
        ("nonce", json!(vec![0; 16])),
        ("held", json!(null)),
        ("extra", json!(false)),
    ] {
        let mut altered = serde_json::to_value(&request).unwrap();
        altered[field] = value;
        let mut bytes = serde_json::to_vec(&altered).unwrap();
        bytes.push(b'\n');
        inputs.push(bytes);
    }
    let mut substituted = request.clone();
    substituted.sources[1].targets[0] = "b".repeat(64);
    inputs.push(line(&substituted));
    substituted.sources.pop();
    inputs.push(line(&substituted));
    let mut truncated = line(&request);
    truncated.pop();
    inputs.extend([truncated, vec![b' '; CHALLENGE_BYTES + 1]]);
    let runtime = runtime();
    for input in inputs {
        let mut output = Vec::new();
        assert!(
            runtime
                .block_on(lab.producer().exchange(Cursor::new(input), &mut output))
                .is_err()
        );
        assert_eq!(frames(&output).len(), 1);
    }
}

#[test]
fn unlocked_or_invalid_evidence_gets_no_frame() {
    let lab = Lab::new();
    let runtime = runtime();
    let mut output = Vec::new();
    assert!(
        runtime
            .block_on(lab.producer().exchange(Cursor::new([]), &mut output))
            .is_err()
    );
    assert!(output.is_empty());
    let _writer = lab.writer();
    fs::remove_file(lab.directory.path().join("1201.generation")).unwrap();
    assert!(
        runtime
            .block_on(lab.producer().exchange(Cursor::new([]), &mut output))
            .is_err()
    );
    assert!(output.is_empty());
}

#[test]
fn loss_after_baseline_flush_blocks_the_echo() {
    struct Release<'a> {
        bytes: &'a mut Vec<u8>,
        writer: Option<File>,
    }
    impl Write for Release<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            drop(self.writer.take());
            Ok(())
        }
    }

    let lab = Lab::new();
    let writer = lab.writer();
    let request = lab.request();
    let mut bytes = Vec::new();
    let output = Release {
        bytes: &mut bytes,
        writer: Some(writer),
    };
    assert!(
        runtime()
            .block_on(lab.producer().exchange(Cursor::new(line(&request)), output))
            .is_err()
    );
    assert_eq!(frames(&bytes).len(), 1);
}
