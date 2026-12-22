//! Starts as the first process of a disposable virtual machine (`scripts/tests/enforcement.sh`).
//! Applies each kind of rule with the installed helper and checks what the kernel then decides.

use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use nix::mount::{MsFlags, mount};
use nix::sys::reboot::{RebootMode, reboot};
use palladium_domain::rule::Rule;
use palladium_native::System;
use palladium_native::commit::Request;
use serde_json::{Value, json};

type Outcome<T = ()> = Result<T, Box<dyn Error>>;

const FILENAME: &str = "palladium.probe";
const PROBE: &str = "/srv/probe";
const HELPER: &str = "/usr/lib/palladium/apply";

/// The starting profile. `{abi}` and `{extra}` differ per case.
const PROFILE: &str = r#"{abi}
profile palladium-probe /srv/probe {
  /srv/probe mr,
  /proc/** r,
{extra}
  ^hat {
    /srv/hat r,
  }
  include if exists <local/palladium.probe>
}
"#;

const PEERS: &str = r#"abi <abi/4.0>,
include <tunables/global>
profile palladium-child {
  /srv/tool mr,
  @{PROC}/** r,
}
profile palladium-peer /srv/peer {
  /srv/peer mr,
  signal receive,
  ptrace (readby, tracedby),
}
"#;

const LIBRARIES: &str = "  /etc/ld.so.cache r,
  /{,usr/}lib/** mr,
  /{,usr/}lib64/** mr,
  /usr/bin/dbus-send mrix,
  /run/bus rw,
  unix peer=(label=unconfined),
  unix (create, getattr, setattr, getopt, setopt, shutdown) addr=none,
  network unix stream,
  capability dac_override,
  dbus send bus=session interface=org.freedesktop.DBus member={Hello,RequestName},
";

struct Case {
    name: &'static str,
    abi: &'static str,
    extra: &'static str,
    rules: Value,
    /// Each operation, and whether it works before and after the rules.
    operations: Vec<(Vec<String>, bool, bool)>,
}

fn case<const COUNT: usize>(
    name: &'static str,
    extra: &'static str,
    rules: Value,
    operations: [(&str, bool, bool); COUNT],
) -> Case {
    let operations = operations
        .map(|(operation, before, after)| {
            (
                operation.split(' ').map(str::to_owned).collect(),
                before,
                after,
            )
        })
        .into();
    Case {
        name,
        abi: "abi <abi/4.0>,",
        extra,
        rules,
        operations,
    }
}

fn cases(peer: u32) -> Vec<Case> {
    let mut cases = path_cases();
    cases.extend(process_cases(peer));
    cases.extend(message_cases());
    cases.extend(isolation_cases());
    cases
}

fn path_cases() -> Vec<Case> {
    vec![
        case(
            "folder scopes",
            "",
            json!([
                {"kind": "children", "path": "/srv/photos", "access": "read"},
                {"kind": "directory", "path": "/srv/other", "access": "read"},
            ]),
            [
                ("list /srv/photos", false, true),
                ("read /srv/photos/one", false, true),
                ("read /srv/photos/album/two", false, false),
                ("list /srv/other", false, true),
                ("read /srv/other/three", false, false),
            ],
        ),
        case(
            "folder tree with a private exception",
            "",
            json!([
                {"kind": "folder", "path": "/srv/photos", "access": "write"},
                {"kind": "file", "path": "/srv/photos/one", "access": "block"},
            ]),
            [
                ("read /srv/photos/album/two", false, true),
                ("write /srv/photos/album/two", false, true),
                ("read /srv/photos/one", false, false),
            ],
        ),
        case(
            "read only",
            "  /srv/photos/one rwk,\n",
            json!([{"kind": "file", "path": "/srv/photos/one", "access": "readonly"}]),
            [
                ("read /srv/photos/one", true, true),
                ("write /srv/photos/one", true, false),
                ("append /srv/photos/one", true, false),
                ("lock /srv/photos/one", true, false),
            ],
        ),
        case(
            "owned files only",
            "  capability dac_override,\n",
            json!([{"kind": "folder", "path": "/srv/photos", "access": "read", "owner": true}]),
            [
                ("read /srv/photos/one", false, true),
                ("read /srv/photos/foreign", false, false),
            ],
        ),
        case(
            "abstraction",
            "",
            json!([{"kind": "abstraction", "name": "palladium-test"}]),
            [("read /srv/photos/one", false, true)],
        ),
    ]
}

fn process_cases(peer: u32) -> Vec<Case> {
    let signals = ("signal {peer} SIGURG", "signal {peer} SIGCONT");
    let (other, allowed) = (
        signals.0.replace("{peer}", &peer.to_string()),
        signals.1.replace("{peer}", &peer.to_string()),
    );
    let (environment, trace) = (
        format!("read /proc/{peer}/environ"),
        format!("trace {peer}"),
    );
    let privileged = "  capability kill,\n  capability sys_ptrace,\n";
    vec![
        case(
            "run under the same profile",
            "",
            json!([{"kind": "execute", "path": "/srv/tool", "transition": "inherit"}]),
            [
                (
                    "run /srv/tool label palladium-probe//&unconfined",
                    false,
                    false,
                ),
                ("run /srv/tool label palladium-probe_(enforce)", false, true),
            ],
        ),
        case(
            "run under another profile",
            "",
            json!([{"kind": "execute", "path": "/srv/tool", "transition": "profile", "profile": "palladium-child"}]),
            [("run /srv/tool label palladium-child_(enforce)", false, true)],
        ),
        case(
            "run unconfined",
            "",
            json!([{"kind": "execute", "path": "/srv/tool", "transition": "unconfined"}]),
            [("run /srv/tool label unconfined", false, true)],
        ),
        case(
            "block running",
            "  /srv/tool mrix,\n",
            json!([{"kind": "execute", "path": "/srv/tool", "transition": "block"}]),
            [("run /srv/tool files 4096", true, false)],
        ),
        case(
            "allow one signal",
            privileged,
            json!([{"kind": "signal", "action": "send", "signal": "cont", "peer": "palladium-peer", "access": "allow"}]),
            [(&allowed, false, true), (&other, false, false)],
        ),
        case(
            "block signals",
            "  capability kill,\n  signal,\n",
            json!([{"kind": "signal", "action": "send", "peer": "palladium-peer", "access": "block"}]),
            [(&allowed, true, false), (&other, true, false)],
        ),
        case(
            "inspect a process",
            privileged,
            json!([{"kind": "ptrace", "action": "read", "peer": "palladium-peer", "access": "allow"}]),
            [(&environment, false, true), (&trace, false, false)],
        ),
        case(
            "control a process",
            privileged,
            json!([{"kind": "ptrace", "action": "trace", "peer": "palladium-peer", "access": "allow"}]),
            [(&trace, false, true)],
        ),
        case(
            "allow a capability",
            "  /srv/owned rw,\n",
            json!([{"kind": "capability", "name": "chown", "access": "allow"}]),
            [("own /srv/owned", false, true)],
        ),
        case(
            "block a capability",
            "  /srv/owned rw,\n  capability,\n",
            json!([{"kind": "capability", "name": "chown", "access": "block"}]),
            [("own /srv/owned", true, false)],
        ),
    ]
}

fn message_cases() -> Vec<Case> {
    let call = "run /usr/bin/dbus-send --bus=unix:path=/run/bus --print-reply --reply-timeout=2000 --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus";
    let (names, id, own, other) = (
        format!("{call}.ListNames"),
        format!("{call}.GetId"),
        format!("{call}.RequestName string:org.example.Probe uint32:0"),
        format!("{call}.RequestName string:org.example.Other uint32:0"),
    );
    vec![
        case(
            "allow one address family and type",
            "",
            json!([{"kind": "network", "family": "inet6", "transport": "stream", "access": "allow"}]),
            [
                ("socket inet stream", false, false),
                ("socket inet6 stream", false, true),
                ("socket inet6 dgram", false, false),
            ],
        ),
        case(
            "block network sockets",
            "  network,\n",
            json!([{"kind": "network", "access": "block"}]),
            [
                ("socket inet stream", true, false),
                ("socket inet6 dgram", true, false),
                ("connect palladium", true, true),
            ],
        ),
        case(
            "allow one abstract socket",
            "",
            json!([{"kind": "unix", "action": "connect", "name": "palladium"}]),
            [
                ("connect palladium", false, true),
                ("connect other", false, false),
            ],
        ),
        case(
            "listen on one abstract socket",
            "",
            json!([{"kind": "unix", "action": "listen", "name": "offer"}]),
            [
                ("listen offer", false, true),
                ("listen spare", false, false),
            ],
        ),
        case(
            "allow one D-Bus call",
            LIBRARIES,
            json!([{"kind": "dbus", "bus": "session", "action": "call", "name": "org.freedesktop.DBus", "member": "ListNames", "access": "allow"}]),
            [(&names, false, true), (&id, false, false)],
        ),
        case(
            "own one D-Bus name",
            LIBRARIES,
            json!([{"kind": "dbus", "bus": "session", "action": "own", "name": "org.example.Probe", "access": "allow"}]),
            [(&own, false, true), (&other, false, false)],
        ),
    ]
}

fn isolation_cases() -> Vec<Case> {
    vec![
        case(
            "mount and unmount one filesystem",
            "  capability sys_admin,\n",
            json!([
                {"kind": "mount", "filesystem": "tmpfs", "source": "tmpfs", "target": "/srv/mounted", "access": "allow"},
                {"kind": "unmount", "target": "/srv/mounted", "access": "allow"},
            ]),
            [
                ("mount /srv/mounted", false, true),
                ("unmount /srv/mounted", false, true),
                ("mount /srv/other", false, false),
            ],
        ),
        case(
            "show one folder elsewhere",
            "  capability sys_admin,\n  umount,\n",
            json!([{"kind": "bind", "source": "/srv/photos", "target": "/srv/mounted", "access": "allow"}]),
            [
                ("bind /srv/other /srv/mounted", false, false),
                ("bind /srv/photos /srv/mounted", false, true),
                ("unmount /srv/mounted", false, true),
            ],
        ),
        case(
            "allow user namespaces",
            "",
            json!([{"kind": "userns", "access": "allow"}]),
            [("userns", false, true)],
        ),
        case(
            "block user namespaces",
            "  userns,\n",
            json!([{"kind": "userns", "access": "block"}]),
            [("userns", true, false)],
        ),
        Case {
            abi: "abi <abi/palladium-test>,",
            ..case(
                "allow an io_uring polling thread",
                "",
                json!([{"kind": "io_uring", "action": "sqpoll", "access": "allow"}]),
                [("polling", false, true)],
            )
        },
        case(
            "limit open files",
            "",
            json!([{"kind": "limit", "resource": "nofile", "value": 99}]),
            [("files 99", false, true)],
        ),
    ]
}

fn main() {
    let result = prepare().and_then(|()| check());
    let mut output = io::stdout();
    let _ = match result {
        Ok(count) => writeln!(output, "ENFORCEMENT PASSED: {count} cases"),
        Err(error) => writeln!(output, "ENFORCEMENT FAILED: {error}"),
    };
    let _ = output.flush();
    thread::sleep(Duration::from_millis(200));
    let _ = reboot(RebootMode::RB_POWER_OFF);
}

fn prepare() -> Outcome {
    for (kind, target) in [
        ("proc", "/proc"),
        ("sysfs", "/sys"),
        ("securityfs", "/sys/kernel/security"),
        ("devtmpfs", "/dev"),
        ("tmpfs", "/run"),
    ] {
        mount(
            Some(kind),
            target,
            Some(kind),
            MsFlags::empty(),
            None::<&str>,
        )?;
    }
    for folder in [
        "/srv/photos/album",
        "/srv/other",
        "/srv/mounted",
        "/etc/apparmor.d/local",
    ] {
        fs::create_dir_all(folder)?;
    }
    for file in [
        "photos/one",
        "photos/album/two",
        "photos/foreign",
        "other/three",
        "owned",
    ] {
        fs::write(Path::new("/srv").join(file), "content")?;
    }
    std::os::unix::fs::chown("/srv/photos/foreign", Some(1000), None)?;
    fs::set_permissions("/srv/photos/foreign", fs::Permissions::from_mode(0o644))?;
    fs::write(
        "/etc/apparmor.d/abstractions/palladium-test",
        "/srv/photos/one r,\n",
    )?;
    // The installed 4.0 ABI predates io_uring rules, which leaves them out of ordinary profiles.
    let abi = fs::read_to_string("/etc/apparmor.d/abi/4.0")?;
    let abi = format!("{abi}\nio_uring {{mask {{sqpoll override_creds\n}}\n}}\n");
    fs::write("/etc/apparmor.d/abi/palladium-test", abi)?;
    fs::write("/run/peers", PEERS)?;
    load("/run/peers")
}

fn load(path: &str) -> Outcome {
    let output = Command::new("/usr/sbin/apparmor_parser")
        .args(["-r", "-K", path])
        .output()?;
    if !output.status.success() {
        return Err(format!("{path}: {}", String::from_utf8_lossy(&output.stderr)).into());
    }
    Ok(())
}

fn check() -> Outcome<usize> {
    let system = System::default();
    writeln!(
        io::stdout(),
        "kernel features: {}",
        json!(system.coverage()?)
    )?;
    let _palladium = UnixListener::bind_addr(&SocketAddr::from_abstract_name("palladium")?)?;
    let _other = UnixListener::bind_addr(&SocketAddr::from_abstract_name("other")?)?;
    start_bus()?;
    let mut peer = Command::new("/srv/peer").arg("wait").spawn()?;
    let mut failures = 0;
    let cases = cases(peer.id());
    for case in &cases {
        let problems = run(&system, case)?;
        let verdict = if problems.is_empty() { "ok" } else { "FAILED" };
        writeln!(io::stdout(), "{verdict:6} {}", case.name)?;
        for problem in &problems {
            writeln!(io::stdout(), "         {problem}")?;
        }
        failures += usize::from(!problems.is_empty());
    }
    failures += usize::from(!check_unsupported(&system)?);
    stop(&mut peer)?;
    if failures > 0 {
        return Err(format!("{failures} cases").into());
    }
    Ok(cases.len() + 1)
}

fn start_bus() -> Outcome {
    let mut bus = Command::new("/usr/bin/dbus-daemon")
        .args(["--config-file=/etc/bus.conf", "--nofork"])
        .spawn()?;
    for _ in 0..100 {
        if Path::new("/run/bus").exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    stop(&mut bus)?;
    Err("the message bus did not start".into())
}

fn stop(child: &mut Child) -> Outcome {
    child.kill()?;
    child.wait()?;
    Ok(())
}

fn install_profile(abi: &str, extra: &str) -> Outcome {
    let path = format!("/etc/apparmor.d/{FILENAME}");
    fs::write(
        &path,
        PROFILE.replace("{abi}", abi).replace("{extra}", extra),
    )?;
    load(&path)
}

/// Compares every operation before the rules, with them and after removing them.
fn run(system: &System, case: &Case) -> Outcome<Vec<String>> {
    let mut problems = Vec::new();
    install_profile(case.abi, case.extra)?;
    compare(case, "before", |(_, before, _)| *before, &mut problems)?;
    match apply(system, &case.rules)? {
        Some(refusal) => problems.push(refusal),
        None => compare(case, "after", |(_, _, after)| *after, &mut problems)?,
    }
    if let Some(refusal) = apply(system, &json!([]))? {
        problems.push(refusal);
    }
    compare(case, "removed", |(_, before, _)| *before, &mut problems)?;
    if Path::new("/etc/apparmor.d/local").join(FILENAME).exists() {
        problems.push("the local file is still there".to_owned());
    }
    Ok(problems)
}

fn compare(
    case: &Case,
    stage: &str,
    expected: impl Fn(&(Vec<String>, bool, bool)) -> bool,
    problems: &mut Vec<String>,
) -> Outcome {
    for operation in &case.operations {
        // Labels hold a space, which also separates the arguments in the tables above.
        let arguments = operation
            .0
            .iter()
            .map(|argument| argument.replace('_', " "));
        let is_allowed = Command::new(PROBE)
            .args(arguments)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success();
        if is_allowed != expected(operation) {
            problems.push(format!(
                "{stage}: {} was {is_allowed}",
                operation.0.join(" ")
            ));
        }
    }
    Ok(())
}

/// Sends a request to the installed helper. Returns its refusal, if any.
fn apply(system: &System, rules: &Value) -> Outcome<Option<String>> {
    let request = Request {
        filename: FILENAME.to_owned(),
        revision: system.show(FILENAME)?.revision,
        rules: serde_json::from_value::<Vec<Rule>>(rules.clone())?,
        accept_high_impact: true,
    };
    let mut child = Command::new(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&serde_json::to_vec(&request)?)?;
    }
    let output = child.wait_with_output()?;
    let refusal = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Ok((!output.status.success()).then_some(refusal))
}

/// A profile written for an older feature ABI must refuse rules that would only look active.
fn check_unsupported(system: &System) -> Outcome<bool> {
    install_profile("abi <abi/3.0>,", "")?;
    let mut is_refused = true;
    for rules in [
        json!([{"kind": "userns", "access": "block"}]),
        json!([{"kind": "io_uring", "action": "sqpoll", "access": "block"}]),
    ] {
        let refusal = apply(system, &rules)?;
        writeln!(io::stdout(), "older ABI, {rules}: {refusal:?}")?;
        is_refused &= refusal.is_some_and(|refusal| refusal.contains("does not enforce"));
    }
    Ok(is_refused)
}
