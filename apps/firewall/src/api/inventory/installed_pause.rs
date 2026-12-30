//! Disposable installed-State fixture, compiled only into the test executable.
mod files;
mod live;
mod peer;
mod supervisor;

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write, stdout};
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustix::fs::OFlags;
use rustix::process::{Pid, geteuid, getpid, getuid};
use serde_json::Value;

use crate::api::inventory::installed_pause::files::{Lease, exact, identity, protected};
use crate::api::inventory::installed_pause::peer::Connection;
use crate::api::inventory::tests::pause::wire::offline::OfflineExchange;
use crate::api::inventory::tests::pause::wire::{Awaiting, Held, Request};
use crate::sessions::new_token;
use crate::state::{Enforcer, Shared};

const EXE: &str = "/usr/local/libexec/palladium-firewalld-pause-state-tests";
const TEST: &str = "api::inventory::installed_pause::installed_offline_pause_state";
const LIVE_TEST: &str = "api::inventory::installed_pause::installed_live_pause_state";
const TRIAL_TEST: &str = "api::inventory::installed_pause::installed_trial_rollback";
const ACK_TEST: &str = "api::inventory::installed_pause::installed_rollback_ack";
const RESUME_TEST: &str = "api::inventory::installed_pause::installed_rollback_resume";
const RESUME_DROP_IN: &str =
    "/run/systemd/system/palladium-firewalld.service.d/pause-resume-state-fixture.conf";
const ACK_DROP_IN: &str =
    "/run/systemd/system/palladium-firewalld.service.d/pause-ack-state-fixture.conf";
const DROP_IN: &str = "/run/systemd/system/palladium-firewalld.service.d/pause-state-fixture.conf";
const LIVE_DROP_IN: &str =
    "/run/systemd/system/palladium-firewalld.service.d/pause-live-state-fixture.conf";
const TRIAL_DROP_IN: &str =
    "/run/systemd/system/palladium-firewalld.service.d/pause-trial-state-fixture.conf";
const BOOT: &str = "/proc/sys/kernel/random/boot_id";
const OPT_IN: &str = "/run/palladium-watch-pause/state";
static BOOTSTRAP: OnceLock<Mutex<Option<Probe>>> = OnceLock::new();

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Offline,
    Live,
    Trial,
    Acknowledgment,
    Resume,
}

fn refused(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, detail)
}

fn invalid(detail: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn command(deadline: Instant, program: &str, args: &[&str]) -> io::Result<String> {
    let budget = remaining(deadline)?.as_millis().clamp(1, 5000);
    let seconds = format!("{}.{:03}s", budget / 1000, budget % 1000);
    let output = Command::new("/usr/bin/timeout")
        .env_clear()
        .env("LC_ALL", "C")
        .args(["--signal=KILL", &seconds, program])
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()?;
    remaining(deadline)?;
    if !output.status.success() {
        return Err(refused("installed fixture control command failed"));
    }
    String::from_utf8(output.stdout).map_err(|_| invalid("invalid fixture control output"))
}

fn preflight(mode: Mode, main: Pid, deadline: Instant) -> io::Result<()> {
    if !getuid().is_root() || !geteuid().is_root() {
        return Err(refused("fixture requires root"));
    }
    let (test, path) = match mode {
        Mode::Offline => {
            exact(OPT_IN, b"probe\n", true)?;
            (TEST, DROP_IN)
        }
        Mode::Live => (LIVE_TEST, LIVE_DROP_IN),
        Mode::Trial => (TRIAL_TEST, TRIAL_DROP_IN),
        Mode::Acknowledgment => (ACK_TEST, ACK_DROP_IN),
        Mode::Resume => {
            exact(
                "/run/palladium-watch-pause/exchange-resume",
                b"probe\n",
                true,
            )?;
            (RESUME_TEST, RESUME_DROP_IN)
        }
    };
    let devices = fs::read_dir("/sys/class/net")?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    if devices != ["lo"]
        || command(deadline, "/usr/bin/systemd-detect-virt", &["--vm"])?.trim() != "qemu"
    {
        return Err(refused(
            "fixture requires a disposable QEMU guest with only loopback",
        ));
    }
    let access = if mode == Mode::Resume {
        "ReadWritePaths=/run/palladium-watch-pause\n"
    } else {
        ""
    };
    let drop_in = format!(
        "[Service]\nType=exec\nRestart=no\nRuntimeMaxSec=30s\nTimeoutStopSec=1s\n{access}ExecStart=\nExecStart={EXE} {test} --exact --ignored --nocapture\n"
    );
    exact(path, drop_in.as_bytes(), false)?;
    let properties = command(
        deadline,
        "/usr/bin/systemctl",
        &[
            "--system",
            "show",
            "--all",
            "--property=MainPID,FragmentPath,DropInPaths,RestrictSUIDSGID,NoNewPrivileges,ProtectSystem",
            "palladium-firewalld.service",
        ],
    )?;
    let properties: BTreeMap<_, _> = properties
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let pid = main.as_raw_nonzero().get().to_string();
    for (field, value) in [
        ("MainPID", pid.as_str()),
        ("DropInPaths", path),
        ("RestrictSUIDSGID", "yes"),
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
    ] {
        if properties.get(field) != Some(&value) {
            return Err(refused(
                "fixture does not have the installed firewall service identity",
            ));
        }
    }
    let unit = properties
        .get("FragmentPath")
        .ok_or_else(|| refused("missing daemon unit fragment"))?;
    let shipped = protected(
        Path::new("/usr/lib/systemd/system/palladium-firewalld.service"),
        OFlags::RDONLY,
    )?;
    let executable = protected(Path::new(EXE), OFlags::RDONLY)?;
    let running = fs::File::open("/proc/self/exe")?;
    if identity(&protected(Path::new(unit), OFlags::RDONLY)?)? != identity(&shipped)?
        || !executable.metadata()?.is_file()
        || identity(&running)? != identity(&executable)?
    {
        return Err(refused(
            "fixture daemon executable or packaged unit changed",
        ));
    }
    Ok(())
}

fn token(value: &str) -> io::Result<[u8; 16]> {
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || [8, 13, 18, 23]
            .into_iter()
            .any(|offset| bytes[offset] != b'-')
    {
        return Err(invalid("fixture UUID did not have its expected form"));
    }
    let compact = value.replace('-', "");
    if compact.len() != 32 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("fixture UUID was not hexadecimal"));
    }
    let mut nonce = [0; 16];
    for (index, item) in nonce.iter_mut().enumerate() {
        *item = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("invalid fixture UUID"))?;
    }
    Ok(nonce)
}

pub(crate) struct Probe {
    mode: Mode,
    lease: Lease,
    held: Held,
    boot: String,
    deadline: Instant,
}

pub(crate) fn take() -> Result<Option<Probe>, String> {
    let Some(bootstrap) = BOOTSTRAP.get() else {
        return Ok(None);
    };
    bootstrap
        .lock()
        .map_err(|_| "State fixture bootstrap failed".to_owned())?
        .take()
        .map(Some)
        .ok_or_else(|| "State fixture bootstrap was already consumed".to_owned())
}

impl Probe {
    pub(crate) fn verify<E: Enforcer>(self, shared: &Shared<E>) -> io::Result<()> {
        let deadline = self.deadline;
        if self.lease.current()? != self.held || fs::read_to_string(BOOT)?.trim() != self.boot {
            return Err(refused(
                "installed fixture lease or boot changed during startup",
            ));
        }
        if self.mode != Mode::Offline {
            return self.verify_live(shared);
        }
        let mut connection = Connection::connect(deadline)?;
        let ready = connection.receive(deadline)?;
        let worker = connection.worker(self.lease.owner, self.mode, deadline)?;
        let header: Value = serde_json::from_slice(&ready)?;
        let watcher = header["watcher"]
            .as_str()
            .ok_or_else(|| invalid("missing worker connection token"))?;
        token(watcher)?;
        let request = Request {
            version: 1,
            boot: self.boot.clone(),
            watcher: watcher.into(),
            owner: self.lease.owner,
            sources: self.lease.sources.clone(),
            held: self.held.clone(),
            flushed: 1,
            nonce: token(&new_token()?)?,
        };
        let (awaiting, stream, ready) = Awaiting::begin(request, &mut ready.as_slice())
            .ok_or_else(|| {
                refused("installed worker baseline did not match the offline binding")
            })?;
        let recheck = |connection: &Connection| -> io::Result<()> {
            worker.check(connection, deadline)?;
            if self.lease.current()? != self.held || fs::read_to_string(BOOT)?.trim() != self.boot {
                return Err(refused("installed fixture lease or boot changed"));
            }
            remaining(deadline)?;
            Ok(())
        };
        recheck(&connection)?;
        let mut outgoing = serde_json::to_vec(awaiting.request())?;
        outgoing.push(b'\n');
        if outgoing.len() > 64 * 1024 {
            return Err(invalid("private challenge exceeded its bound"));
        }
        connection.send(&outgoing, deadline)?;
        let evidence = awaiting
            .evidence(&stream, &mut connection.receive(deadline)?.as_slice())
            .ok_or_else(|| refused("installed worker evidence did not match the challenge"))?;
        let exchange = OfflineExchange {
            stream,
            ready,
            evidence,
            deadline,
        };
        let mut failure = None;
        exchange
            .check(shared, |_, _| match recheck(&connection) {
                Ok(()) => true,
                Err(error) => {
                    failure = Some(error);
                    false
                }
            })
            .ok_or_else(|| {
                failure.unwrap_or_else(|| refused("already-offline State verdict was not current"))
            })?;
        recheck(&connection)?;
        // The socket closes before the independently held exclusive lease.
        drop(connection);
        drop(self);
        Ok(())
    }
}

fn installed_probe(mode: Mode) {
    let deadline = Instant::now() + Duration::from_secs(30);
    preflight(mode, getpid(), deadline)
        .expect("verify disposable installed daemon fixture before startup");
    let lease = Lease::open(mode).expect("prepare protected fixture lease before startup");
    let held = lease.current().expect("retain protected lease tuple");
    let boot = fs::read_to_string(BOOT).unwrap().trim().to_owned();
    token(&boot).expect("read current fixture boot identity");
    assert!(
        BOOTSTRAP
            .set(Mutex::new(Some(Probe {
                mode,
                lease,
                held,
                boot,
                deadline
            })))
            .is_ok()
    );
    crate::linux::run(vec!["daemon".into()]).expect("verify installed State fixture");
    assert!(BOOTSTRAP.get().unwrap().lock().unwrap().is_none());
}

#[test]
#[ignore = "requires the isolated installed firewalld research fixture in a no-NIC QEMU guest"]
fn installed_offline_pause_state() {
    installed_probe(Mode::Offline);
    writeln!(
        stdout().lock(),
        "PASS already-offline installed State checked with the same held worker and lease"
    )
    .unwrap();
}

#[test]
#[ignore = "requires the isolated installed firewalld research fixture and live stock Podman in a no-NIC QEMU guest"]
fn installed_live_pause_state() {
    installed_probe(Mode::Live);
    writeln!(
        stdout().lock(),
        "PASS installed State accepted the live binding and invalidated it in the fresh offline view on the same worker"
    )
    .unwrap();
}

fn installed_trial(mode: Mode) {
    let options = crate::daemon::Options::default();
    let rules = options.firewall.rules;
    let unused = || {
        for path in [&rules, &rules.with_extension("good"), &options.socket] {
            assert!(
                fs::symlink_metadata(path)
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            );
        }
    };
    unused();
    installed_probe(mode);
    unused();
}

#[test]
#[ignore = "requires a fresh installed firewalld research fixture and live stock Podman in a no-NIC QEMU guest"]
fn installed_trial_rollback() {
    installed_trial(Mode::Trial);
    writeln!(
        stdout().lock(),
        "PASS installed State rolled back the live container trial before its deadline on the same worker"
    )
    .unwrap();
}

#[test]
#[ignore = "requires the isolated installed rollback acknowledgment fixture in a no-NIC QEMU guest"]
fn installed_rollback_ack() {
    installed_trial(Mode::Acknowledgment);
    writeln!(
        stdout().lock(),
        "PASS installed State acknowledged rollback while the separate supervisor child held the exclusive lease"
    )
    .unwrap();
}

#[test]
#[ignore = "requires the isolated installed resume fixture in a no-NIC QEMU guest"]
fn installed_rollback_resume() {
    installed_trial(Mode::Resume);
    writeln!(
        stdout().lock(),
        "PASS installed State resumed the same worker with a new binding after rollback and generation advance"
    )
    .unwrap();
}
