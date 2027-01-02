//! Starts as the first process of a disposable virtual machine (`scripts/tests/enforcement.sh`).
//! Applies each kind of rule with the installed helper and checks what the kernel then decides.

use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use nix::fcntl::OFlag;
use nix::mount::{MsFlags, mount};
use nix::sys::reboot::{RebootMode, reboot};
use palladium_domain::fragment::{CapabilityChange, PathChange, Permission, StatementChange};
use palladium_domain::rule::{Access, Rule};
use palladium_native::System;
use palladium_native::change::{Addition, Change, Removal, SavedSet};
use palladium_native::commit::Request;
use palladium_native::fragment::{FragmentEdit, SourceDraft, Target};
use palladium_native::mode::{Mode, Status, Switch};
use serde_json::{Value, json};

type Outcome<T = ()> = Result<T, Box<dyn Error>>;

const FILENAME: &str = "palladium.probe";
const PROBE: &str = "/srv/probe";
const HELPER: &str = "/usr/lib/palladium/apply";
const SHARED_CAPABILITY: &str = "/etc/apparmor.d/abstractions/palladium-capability-test";
const PACKAGE_QUERY: &str = "/usr/bin/dpkg-query";
const PROFILE_NETWORK: &str = "/etc/apparmor.d/palladium-network-body-test";
const SHARED_NETWORK: &str = "/etc/apparmor.d/abstractions/palladium-network-test";
const PROFILE_CAPABILITY: &str = "/etc/apparmor.d/palladium-capability-body-test";
const PROFILE_PATH: &str = "/etc/apparmor.d/palladium-path-body-test";
const HANDWRITTEN_GRANT: &str = "  capability chown, # handwritten
";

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

/// A program with an awkward path. Ubuntu ships profiles like this one for many apps.
const APP: &str = "/srv/My é Apps (2)/probe";
const LABEL: &str = r#"abi <abi/4.0>,
profile palladium-label "/srv/My é Apps (2)/probe" flags=(unconfined) {
  userns,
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
    // The guest has no package database. Only the handwritten fixtures are administrator-owned.
    let arguments: Vec<_> = std::env::args().collect();
    if arguments
        .first()
        .is_some_and(|program| program == PACKAGE_QUERY)
    {
        if let [_, search, separator, path] = arguments.as_slice()
            && search == "-S"
            && separator == "--"
            && matches!(
                path.as_str(),
                SHARED_CAPABILITY
                    | PROFILE_CAPABILITY
                    | SHARED_NETWORK
                    | PROFILE_NETWORK
                    | PROFILE_PATH
            )
        {
            let _ = writeln!(
                io::stderr(),
                "dpkg-query: no path found matching pattern {path}"
            );
            std::process::exit(1);
        }
        return;
    }
    // Palladium asks this program for the system log, because the machine has no journal.
    if std::env::args().len() > 1 {
        let _ = print_log();
        return;
    }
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
    check_dbus_object_block(&system)?;
    writeln!(io::stdout(), "ok     D-Bus object block")?;
    check_protected_location(&system)?;
    writeln!(io::stdout(), "ok     protected folder location")?;
    check_cached_reload(&system)?;
    writeln!(io::stdout(), "ok     cached startup after clearing rules")?;
    failures += usize::from(!check_unsupported(&system)?);
    let problems = check_program(&system, peer.id())?;
    writeln!(io::stdout(), "added program: {problems:?}")?;
    failures += usize::from(!problems.is_empty());
    let problems = check_denials()?;
    writeln!(io::stdout(), "from watching to enforcing: {problems:?}")?;
    failures += usize::from(!problems.is_empty());
    check_shared_capability(&system)?;
    writeln!(io::stdout(), "ok     handwritten shared capability")?;
    check_profile_capability(&system)?;
    writeln!(io::stdout(), "ok     handwritten profile capability")?;
    check_handwritten_statements(&system, peer.id())?;
    writeln!(io::stdout(), "ok     handwritten rule statements")?;
    check_profile_path(&system)?;
    writeln!(io::stdout(), "ok     handwritten profile path")?;
    stop(&mut peer)?;
    if failures > 0 {
        return Err(format!("{failures} cases").into());
    }
    Ok(cases.len() + 10)
}

fn check_profile_path(system: &System) -> Outcome {
    const FIRST: &str = "/srv/path-edited";
    const SIBLING: &str = "/srv/path-sibling";
    const ALLOW: &str = "  allow owner /srv/photos/one r, # handwritten\n";
    const DENY: &str = "  deny owner /srv/photos/one r, # handwritten\n";
    for binary in [FIRST, SIBLING] {
        fs::copy(PROBE, binary)?;
    }
    let original = format!(
        "abi <abi/4.0>,\n{FIRST} {{\n  {FIRST} mr,\n{ALLOW}}}\n\
         {SIBLING} {{\n  {SIBLING} mr,\n{ALLOW}}}\n"
    );
    fs::write(PROFILE_PATH, &original)?;
    load(PROFILE_PATH)?;
    let readable = |program| -> Outcome<bool> {
        let status = Command::new(program)
            .args(["read", "/srv/photos/one"])
            .stderr(Stdio::null())
            .status()?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err("Profile path probe terminated unexpectedly.".into()),
        }
    };
    if !readable(FIRST)? || !readable(SIBLING)? {
        return Err("Both original profile path rules must allow reads.".into());
    }
    let target = Target::Profile {
        filename: "palladium-path-body-test".into(),
        label: FIRST.into(),
    };
    let fragment = system.fragment(&target)?;
    let index = fragment
        .paths
        .iter()
        .position(|path| path.owner && path.path == "/srv/photos/one")
        .ok_or("The original owner path was not indexed.")?;
    let edit = FragmentEdit {
        revision: fragment.revision,
        target: target.clone(),
        rules: Vec::new(),
        paths: vec![PathChange {
            index,
            access: Some(Permission::DenyRead),
        }],
        capabilities: Vec::new(),
        statements: Vec::new(),
        accept_high_impact: false,
    };
    system.preview_fragment(&edit)?;
    if let Some(refusal) = send(&Change::Fragment(edit))? {
        return Err(refusal.into());
    }
    if fs::read_to_string(PROFILE_PATH)? != original.replacen(ALLOW, DENY, 1)
        || readable(FIRST)?
        || !readable(SIBLING)?
    {
        return Err("The path denial must apply only to the selected profile.".into());
    }
    let source = system.fragment_source(&target)?;
    let mut review = system.preview_fragment_source(&SourceDraft {
        target: target.clone(),
        revision: source.revision,
        text: source.text.replacen(DENY, ALLOW, 1),
    })?;
    review.edit.confirmed = true;
    if let Some(refusal) = send(&Change::Source(review.edit))? {
        return Err(refusal.into());
    }
    if fs::read_to_string(PROFILE_PATH)? != original || !readable(FIRST)? || !readable(SIBLING)? {
        return Err("The source restoration must reload the original path permission.".into());
    }
    let source = system.fragment_source(&target)?;
    let appended = "  deny /srv/photos/one r,";
    let mut review = system.preview_fragment_source(&SourceDraft {
        target: target.clone(),
        revision: source.revision,
        text: source.text + appended,
    })?;
    review.edit.confirmed = true;
    if let Some(refusal) = send(&Change::Source(review.edit))? {
        return Err(refusal.into());
    }
    let fragment = system.fragment(&target)?;
    let index = fragment
        .paths
        .iter()
        .position(|path| {
            path.path == "/srv/photos/one" && !path.owner && path.access == Permission::DenyRead
        })
        .ok_or("The appended denial was not indexed as a path rule.")?;
    if readable(FIRST)? || !readable(SIBLING)? {
        return Err("The appended denial must apply only to the selected profile.".into());
    }
    let remove = FragmentEdit {
        target,
        revision: fragment.revision,
        rules: fragment.rules,
        paths: vec![PathChange {
            index,
            access: None,
        }],
        capabilities: Vec::new(),
        statements: Vec::new(),
        accept_high_impact: true,
    };
    if let Some(refusal) = send(&Change::Fragment(remove))? {
        return Err(refusal.into());
    }
    if fs::read_to_string(PROFILE_PATH)? != original || !readable(FIRST)? || !readable(SIBLING)? {
        return Err("Removing the appended rule must restore the original policy.".into());
    }
    Ok(())
}

fn check_shared_capability(system: &System) -> Outcome {
    symlink("/init", PACKAGE_QUERY)?;
    fs::write(
        SHARED_CAPABILITY,
        "  capability chown, # handwritten\n  owner /srv/photos/* r, # original path\n",
    )?;
    for (name, policy) in [
        (
            "cap-edited",
            "include <abstractions/palladium-capability-test>",
        ),
        ("cap-unrelated", "capability chown,"),
    ] {
        let program = format!("/srv/{name}");
        let file = format!("/etc/apparmor.d/{name}");
        fs::copy(PROBE, &program)?;
        fs::write(
            &file,
            format!(
                "abi <abi/4.0>,\n{program} {{\n  {program} mr,\n  /srv/owned rw,\n  {policy}\n}}\n"
            ),
        )?;
        load(&file)?;
    }
    let target = Target::Shared {
        name: "palladium-capability-test".into(),
    };
    check_capability_edits(
        system,
        target.clone(),
        SHARED_CAPABILITY,
        "cap-edited",
        "cap-unrelated",
    )?;
    check_shared_source_path(system, target)
}

fn check_shared_source_path(system: &System, target: Target) -> Outcome {
    let can_read = || -> Outcome<bool> {
        let status = Command::new("/srv/cap-edited")
            .args(["read", "/srv/photos/one"])
            .status()?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err("Path access probe terminated unexpectedly.".into()),
        }
    };
    let source = system.fragment_source(&target)?;
    let original = source.text;
    let proposed = original.replace("owner /srv/photos/* r,", "deny owner /srv/photos/* r,");
    let mut edit = system
        .preview_fragment_source(&SourceDraft {
            target: target.clone(),
            revision: source.revision,
            text: proposed.clone(),
        })?
        .edit;
    if edit.paths.len() != 1
        || !edit.capabilities.is_empty()
        || !can_read()?
        || !send(&Change::Source(edit.clone()))?.is_some_and(|message| message.contains("confirm"))
        || fs::read_to_string(SHARED_CAPABILITY)? != original
        || !can_read()?
    {
        return Err("Unconfirmed shared source changes must preserve path access.".into());
    }
    edit.confirmed = true;
    if let Some(refusal) = send(&Change::Source(edit))? {
        return Err(refusal.into());
    }
    if fs::read_to_string(SHARED_CAPABILITY)? != proposed || can_read()? {
        return Err("The shared source denial must block the selected path.".into());
    }
    let source = system.fragment_source(&target)?;
    let mut edit = system
        .preview_fragment_source(&SourceDraft {
            target,
            revision: source.revision,
            text: proposed.replace(
                "deny owner /srv/photos/* r,",
                "allow owner /srv/photos/* r,",
            ),
        })?
        .edit;
    edit.confirmed = true;
    if let Some(refusal) = send(&Change::Source(edit))? {
        return Err(refusal.into());
    }
    if !can_read()? {
        return Err("The shared source grant must restore selected path access.".into());
    }
    writeln!(io::stdout(), "ok     shared source path policy")?;
    Ok(())
}

fn check_profile_capability(system: &System) -> Outcome {
    for name in ["body-edited", "body-unrelated"] {
        fs::copy(PROBE, format!("/srv/{name}"))?;
    }
    fs::write(
        PROFILE_CAPABILITY,
        format!(
            "abi <abi/4.0>,
/srv/body-edited {{
  /srv/body-edited mr,
  /srv/owned rw,
{HANDWRITTEN_GRANT}}}
/srv/body-unrelated {{
  /srv/body-unrelated mr,
  /srv/owned rw,
  capability chown,
}}
"
        ),
    )?;
    load(PROFILE_CAPABILITY)?;
    let target = Target::Profile {
        filename: "palladium-capability-body-test".into(),
        label: "/srv/body-edited".into(),
    };
    check_capability_edits(
        system,
        target,
        PROFILE_CAPABILITY,
        "body-edited",
        "body-unrelated",
    )
}

fn check_capability_edits(
    system: &System,
    target: Target,
    path: &str,
    edited: &str,
    unaffected: &str,
) -> Outcome {
    let original = fs::read_to_string(path)?;
    let allowed = |name| -> Outcome<bool> {
        std::os::unix::fs::chown("/srv/owned", Some(0), None)?;
        let status = Command::new(format!("/srv/{name}"))
            .args(["own", "/srv/owned"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(format!("Capability probe {name} terminated unexpectedly: {status}").into()),
        }
    };
    if !allowed(edited)? || !allowed(unaffected)? {
        return Err("Both original capability permissions must be enforced".into());
    }
    let block = FragmentEdit {
        revision: system.fragment(&target)?.revision,
        target: target.clone(),
        rules: vec![],
        paths: vec![],
        statements: vec![],
        capabilities: vec![CapabilityChange {
            index: 0,
            access: Some(Access::Block),
        }],
        accept_high_impact: false,
    };
    if let Some(refusal) = send(&Change::Fragment(block.clone()))? {
        return Err(refusal.into());
    }
    let blocked = fs::read_to_string(path)?;
    if blocked
        != original.replace(
            HANDWRITTEN_GRANT,
            "  audit deny capability chown, # handwritten\n",
        )
        || allowed(edited)?
        || !allowed(unaffected)?
    {
        return Err("Edited capability denial must affect only its consumer".into());
    }
    let mut restore = block;
    restore.revision = system.fragment(&target)?.revision;
    restore.capabilities[0].access = Some(Access::Allow);
    if !send(&Change::Fragment(restore.clone()))?.is_some_and(|message| message.contains("Confirm"))
        || fs::read_to_string(path)? != blocked
        || allowed(edited)?
        || !allowed(unaffected)?
    {
        return Err("Unconfirmed capability change must leave policy and kernel unchanged".into());
    }
    let source = system.fragment_source(&target)?;
    let mut review = system
        .preview_fragment_source(&SourceDraft {
            target: target.clone(),
            revision: source.revision,
            text: source
                .text
                .replace("audit deny capability chown,", "capability chown,"),
        })?
        .edit;
    if !send(&Change::Source(review.clone()))?.is_some_and(|message| message.contains("confirm"))
        || fs::read_to_string(path)? != blocked
        || allowed(edited)?
    {
        return Err("Source changes must be confirmed before applying".into());
    }
    review.confirmed = true;
    if let Some(refusal) = send(&Change::Source(review))? {
        return Err(refusal.into());
    }
    if fs::read_to_string(path)? != original || !allowed(edited)? || !allowed(unaffected)? {
        return Err("Confirmed capability restoration must reload its consumer".into());
    }
    let source = system.fragment_source(&target)?;
    let mut review = system
        .preview_fragment_source(&SourceDraft {
            target: target.clone(),
            revision: source.revision,
            text: source.text + "  audit deny capability chown,\n",
        })?
        .edit;
    review.confirmed = true;
    if let Some(refusal) = send(&Change::Source(review))? {
        return Err(refusal.into());
    }
    if allowed(edited)? || !allowed(unaffected)? {
        return Err("The appended capability denial must affect only its consumer.".into());
    }
    let fragment = system.fragment(&target)?;
    let index = fragment
        .capabilities
        .iter()
        .position(|capability| {
            capability.access == Access::Block && capability.name.word() == "chown"
        })
        .ok_or("The appended denial was not indexed as a capability rule.")?;
    let remove = FragmentEdit {
        target,
        revision: fragment.revision,
        rules: fragment.rules,
        paths: vec![],
        statements: vec![],
        capabilities: vec![CapabilityChange {
            index,
            access: None,
        }],
        accept_high_impact: true,
    };
    if let Some(refusal) = send(&Change::Fragment(remove))? {
        return Err(refusal.into());
    }
    if fs::read_to_string(path)? != original || !allowed(edited)? || !allowed(unaffected)? {
        return Err("Removing the appended denial must restore the original policy.".into());
    }
    writeln!(
        io::stdout(),
        "ok     appended capability denial and graphical removal for {edited}"
    )?;
    Ok(())
}

fn check_handwritten_statements(system: &System, peer: u32) -> Outcome {
    const GRANT: &str = "  network, # all sockets\n";
    const SIGNAL: &str = "  signal send set=(cont) peer=\"palladium-peer\", # one peer\n";
    const PIVOT: &str = "  pivot_root, # root filesystem\n";
    let rules = format!("{GRANT}{SIGNAL}{PIVOT}");
    fs::write(SHARED_NETWORK, &rules)?;
    let policy = |name, rules| -> Outcome<String> {
        let path = format!("/srv/{name}");
        fs::copy(PROBE, &path)?;
        Ok(format!("{path} {{\n  {path} mr,\n{rules}}}\n"))
    };
    let shared_policy = policy(
        "network-shared",
        "  #include <abstractions/palladium-network-test>\n",
    )?;
    let profile_policy = policy("network-profile", &rules)?;
    let sibling_policy = policy("network-sibling", &rules)?;
    let combined = format!("abi <abi/4.0>,\n{profile_policy}{sibling_policy}");
    fs::write(
        "/etc/apparmor.d/palladium-network-shared-consumer",
        format!("abi <abi/4.0>,\n{shared_policy}"),
    )?;
    fs::write(PROFILE_NETWORK, &combined)?;
    load("/etc/apparmor.d/palladium-network-shared-consumer")?;
    load(PROFILE_NETWORK)?;

    let sockets = |name| -> Outcome<[bool; 3]> {
        let mut allowed = [false; 3];
        for (index, family) in ["inet", "inet6", "netlink"].into_iter().enumerate() {
            let status = Command::new(format!("/srv/{name}"))
                .args(["socket", family, "dgram"])
                .status()?;
            allowed[index] = match status.code() {
                Some(0) => true,
                Some(1) => false,
                _ => return Err(format!("Socket probe {family} terminated unexpectedly.").into()),
            };
        }
        Ok(allowed)
    };
    for (target, file, name) in [
        (
            Target::Shared {
                name: "palladium-network-test".into(),
            },
            SHARED_NETWORK,
            "network-shared",
        ),
        (
            Target::Profile {
                filename: "palladium-network-body-test".into(),
                label: "/srv/network-profile".into(),
            },
            PROFILE_NETWORK,
            "network-profile",
        ),
    ] {
        if sockets(name)? != [true; 3] || sockets("network-sibling")? != [true; 3] {
            return Err("The original network grants did not allow every test socket.".into());
        }
        let original = fs::read_to_string(file)?;
        let signal = |program| -> Outcome<bool> {
            let status = Command::new(format!("/srv/{program}"))
                .args(["signal", &peer.to_string(), "SIGCONT"])
                .status()?;
            match status.code() {
                Some(0) => Ok(true),
                Some(1) => Ok(false),
                _ => Err("Signal probe terminated unexpectedly.".into()),
            }
        };
        let mut edit = FragmentEdit {
            revision: system.fragment(&target)?.revision,
            target: target.clone(),
            rules: vec![],
            paths: vec![],
            capabilities: vec![],
            statements: vec![StatementChange {
                index: 1,
                access: Some(Access::Block),
            }],
            accept_high_impact: false,
        };
        if !signal(name)? || !signal("network-sibling")? {
            return Err("Both original signal permissions must be enforced.".into());
        }
        edit.accept_high_impact = true;
        if let Some(refusal) = send(&Change::Fragment(edit.clone()))? {
            return Err(refusal.into());
        }
        let expected = original.replacen(
            SIGNAL,
            &SIGNAL.replacen("  signal", "  audit deny signal", 1),
            1,
        );
        if fs::read_to_string(file)? != expected || signal(name)? || !signal("network-sibling")? {
            return Err("The signal denial must apply only to its consumer.".into());
        }
        edit.revision = system.fragment(&target)?.revision;
        edit.statements[0].access = Some(Access::Allow);
        if let Some(refusal) = send(&Change::Fragment(edit.clone()))? {
            return Err(refusal.into());
        }
        if fs::read_to_string(file)? != original || !signal(name)? {
            return Err("Restored signal permissions did not reload.".into());
        }
        writeln!(io::stdout(), "ok     specific signal in {name}")?;

        let source = system.fragment_source(&target)?;
        let mut review = system
            .preview_fragment_source(&SourceDraft {
                target: target.clone(),
                revision: source.revision,
                text: source.text
                    + "  audit deny signal send set=(cont) peer=\"palladium-peer\",\n",
            })?
            .edit;
        review.confirmed = true;
        if let Some(refusal) = send(&Change::Source(review))? {
            return Err(refusal.into());
        }
        if signal(name)? || !signal("network-sibling")? {
            return Err("The appended signal denial must apply only to its consumer.".into());
        }
        let fragment = system.fragment(&target)?;
        let index = fragment
            .statements
            .iter()
            .position(|statement| {
                statement.access == Access::Block
                    && statement.title == "Send SIGCONT to palladium-peer"
            })
            .ok_or("The appended denial was not indexed as a signal rule.")?;
        edit.revision = fragment.revision;
        edit.statements[0] = StatementChange {
            index,
            access: None,
        };
        if let Some(refusal) = send(&Change::Fragment(edit.clone()))? {
            return Err(refusal.into());
        }
        if fs::read_to_string(file)? != original || !signal(name)? {
            return Err(
                "Removing the appended denial must restore the original signal policy.".into(),
            );
        }
        writeln!(
            io::stdout(),
            "ok     appended signal denial and graphical removal for {name}"
        )?;

        edit.revision = system.fragment(&target)?.revision;
        edit.statements[0] = StatementChange {
            index: 2,
            access: Some(Access::Block),
        };
        match system.preview_fragment(&edit) {
            Ok(_) => {
                if let Some(refusal) = send(&Change::Fragment(edit.clone()))? {
                    return Err(refusal.into());
                }
                if fs::read_to_string(file)?
                    != original.replacen(PIVOT, "  audit deny pivot_root, # root filesystem\n", 1)
                {
                    return Err("The root filesystem edit changed other policy.".into());
                }
                edit.revision = system.fragment(&target)?.revision;
                edit.statements[0].access = Some(Access::Allow);
                if let Some(refusal) = send(&Change::Fragment(edit.clone()))? {
                    return Err(refusal.into());
                }
                if fs::read_to_string(file)? != original {
                    return Err("The root filesystem rule did not restore.".into());
                }
                writeln!(io::stdout(), "ok     root filesystem rule reload in {name}")?;
            }
            Err(error) => {
                let error = error.to_string();
                if !(error.contains("does not enforce changes to the root filesystem")
                    || error.contains("does not enforce one of the rules"))
                    || send(&Change::Fragment(edit.clone()))?.as_deref() != Some(error.as_str())
                    || fs::read_to_string(file)? != original
                {
                    return Err(error.into());
                }
                writeln!(
                    io::stdout(),
                    "refused root filesystem rule in {name}: {error}"
                )?;
            }
        }

        edit.revision = system.fragment(&target)?.revision;
        edit.statements[0] = StatementChange {
            index: 0,
            access: Some(Access::Block),
        };
        if let Err(error) = system.preview_fragment(&edit) {
            let error = error.to_string();
            if !error.contains("does not enforce one of the rules")
                || send(&Change::Fragment(edit.clone()))?.as_deref() != Some(error.as_str())
                || fs::read_to_string(file)? != original
                || sockets(name)? != [true; 3]
            {
                return Err(error.into());
            }
            writeln!(
                io::stdout(),
                "refused broad networking in {name}: unavailable kernel or profile ABI feature"
            )?;
            continue;
        }
        edit.accept_high_impact = false;
        if !send(&Change::Fragment(edit.clone()))?
            .is_some_and(|message| message.contains("Confirm"))
            || fs::read_to_string(file)? != original
        {
            return Err("Unconfirmed network changes must leave the policy unchanged.".into());
        }
        edit.accept_high_impact = true;
        if let Some(refusal) = send(&Change::Fragment(edit.clone()))? {
            return Err(refusal.into());
        }
        if fs::read_to_string(file)?
            != original.replacen(GRANT, "  audit deny network, # all sockets\n", 1)
            || sockets(name)? != [false; 3]
            || sockets("network-sibling")? != [true; 3]
        {
            return Err(
                "The broad network denial must block the three families only in its consumer."
                    .into(),
            );
        }
        edit.revision = system.fragment(&target)?.revision;
        edit.statements[0].access = Some(Access::Allow);
        if let Some(refusal) = send(&Change::Fragment(edit.clone()))? {
            return Err(refusal.into());
        }
        if fs::read_to_string(file)? != original || sockets(name)? != [true; 3] {
            return Err("Restored network permissions did not reload.".into());
        }
        writeln!(io::stdout(), "ok     broad networking in {name}")?;
    }
    Ok(())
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
    if !system.show(FILENAME)?.rules.is_empty() {
        problems.push("the profile still lists managed rules".to_owned());
    }
    Ok(problems)
}

/// Check a matched D-Bus call, a second permitted method and removal of the rule.
fn check_dbus_object_block(system: &System) -> Outcome {
    let extra = format!(
        "{LIBRARIES}  dbus send bus=session interface=org.freedesktop.DBus member={{ListNames,GetId}},\n"
    );
    install_profile("abi <abi/4.0>,", &extra)?;
    let call = |method: &str| -> Outcome<bool> {
        Ok(Command::new(PROBE)
            .args([
                "run",
                "/usr/bin/dbus-send",
                "--bus=unix:path=/run/bus",
                "--print-reply",
                "--reply-timeout=2000",
                "--dest=org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                method,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success())
    };
    for block in [false, true, false] {
        let rules = if block {
            json!([{
                "kind": "dbus", "bus": "session", "action": "call", "access": "block",
                "by_object": true, "path": "/org/freedesktop/DBus",
                "interface": "org.freedesktop.DBus", "member": "ListNames"
            }])
        } else {
            json!([])
        };
        if let Some(refusal) = apply(system, &rules)? {
            return Err(refusal.into());
        }
        if call("org.freedesktop.DBus.ListNames")? == block || !call("org.freedesktop.DBus.GetId")?
        {
            return Err(
                format!("D-Bus object block did not match exactly while enabled={block}").into(),
            );
        }
    }
    Ok(())
}

/// Check the specific operations the optional location restriction promises.
fn check_protected_location(system: &System) -> Outcome {
    const FOLDER: &str = "/srv/location";
    const FILE: &str = "/srv/location/report";
    const SIBLING: &str = "/srv/location/notes";
    fs::create_dir_all(FOLDER)?;
    std::os::unix::fs::chown(FOLDER, Some(1000), Some(1000))?;
    for path in [FILE, SIBLING] {
        fs::write(path, "example")?;
        std::os::unix::fs::chown(path, Some(1000), Some(1000))?;
    }

    install_profile(
        "abi <abi/4.0>,",
        "  /srv/location/ rw,\n  /srv/location/* rw,\n  mount,\n  capability sys_admin,\n",
    )?;
    let check_user = |verb: &str, path: &str, expected| -> Outcome {
        let success = Command::new(PROBE)
            .args([verb, path])
            .uid(1000)
            .gid(1000)
            .status()?
            .success();
        if success != expected {
            return Err(format!("{verb} {path}: expected {expected}, got {success}").into());
        }
        Ok(())
    };
    let check_mount = |source: &str, expected| -> Outcome {
        let success = Command::new(PROBE)
            .args(["bind", source, "/srv/mounted"])
            .status()?
            .success();
        if success {
            nix::mount::umount("/srv/mounted")?;
        }
        if success != expected {
            return Err(format!("mount from {source}: expected {expected}, got {success}").into());
        }
        Ok(())
    };

    for enabled in [false, true, false] {
        let rules = if enabled {
            json!([{"kind": "file", "path": FILE, "access": "readonly", "protect_location": true}])
        } else {
            json!([])
        };
        if let Some(refusal) = apply(system, &rules)? {
            return Err(refusal.into());
        }
        check_user("permissions", FOLDER, !enabled)?;
        check_user("read", FILE, true)?;
        check_user("write", FILE, !enabled)?;
        check_user("write", SIBLING, true)?;
        check_mount(FOLDER, !enabled)?;
        check_mount("/srv/other", true)?;
    }
    Ok(())
}

/// Repeat the distribution loader's cached load after removing the last managed grant.
fn check_cached_reload(system: &System) -> Outcome {
    let path = format!("/etc/apparmor.d/{FILENAME}");
    let cache = "/run/palladium-cache";
    let cached_load = || -> Outcome {
        let output = Command::new("/usr/sbin/apparmor_parser")
            .args([
                "--replace",
                "--write-cache",
                "--cache-loc",
                cache,
                "/etc/apparmor.d",
            ])
            .output()?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
        }
        Ok(())
    };
    let start_again = || -> Outcome {
        // Start with no test profile in the kernel. Reload the on-disk policy directory using
        // the populated cache, as the normal startup loader does.
        let output = Command::new("/usr/sbin/apparmor_parser")
            .args(["--remove", "--skip-cache", &path])
            .output()?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
        }
        cached_load()
    };
    let grant = json!([{"kind": "file", "path": "/srv/photos/one", "access": "read"}]);
    let can_read = || -> Outcome<bool> {
        Ok(Command::new(PROBE)
            .args(["read", "/srv/photos/one"])
            .uid(1000)
            .gid(1000)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success())
    };
    install_profile("abi <abi/4.0>,", "")?;
    cached_load()?;
    start_again()?;
    if can_read()? {
        return Err("The initial cached profile granted an ordinary read.".into());
    }
    if let Some(refusal) = apply(system, &grant)? {
        return Err(refusal.into());
    }
    cached_load()?;
    start_again()?;
    if !can_read()? {
        return Err("The cached profile lost the test grant.".into());
    }
    if let Some(refusal) = apply(system, &json!([]))? {
        return Err(refusal.into());
    }
    if can_read()? {
        return Err("The immediate reload kept the removed grant.".into());
    }
    start_again()?;
    if can_read()? {
        return Err("The startup loader restored the removed grant.".into());
    }

    install_profile("abi <abi/4.0>,", "  /srv/photos/one r,\n")?;
    cached_load()?;
    if !can_read()? {
        return Err("The ordinary account cannot read the test file before the block.".into());
    }
    let block = json!([{"kind": "file", "path": "/srv/photos/one", "access": "block"}]);
    if let Some(refusal) = apply(system, &block)? {
        return Err(refusal.into());
    }
    cached_load()?;
    start_again()?;
    if can_read()? {
        return Err("The cached profile failed to keep the file blocked.".into());
    }
    if let Some(refusal) = apply(system, &json!([]))? {
        return Err(refusal.into());
    }
    start_again()?;
    if !can_read()? {
        return Err("The startup loader restored the removed block.".into());
    }
    Ok(())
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

/// Gives the test profile these rules. Returns the refusal, if any.
fn apply(system: &System, rules: &Value) -> Outcome<Option<String>> {
    let rules: Vec<Rule> = serde_json::from_value(rules.clone())?;
    let request = Request {
        filename: FILENAME.to_owned(),
        revision: system.show(FILENAME)?.revision,
        set_revisions: system.set_revisions(&rules)?,
        rules,
        accept_high_impact: true,
    };
    send(&Change::Edit(request))
}

/// Has the installed helper make a change. Returns its refusal, if any.
fn send(change: &Change) -> Outcome<Option<String>> {
    let summary = System::default().authorization_summary(change)?;
    send_reviewed(change, &summary)
}

fn send_reviewed(change: &Change, summary: &str) -> Outcome<Option<String>> {
    let mut child = Command::new(HELPER)
        .arg(summary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&serde_json::to_vec(change)?)?;
    }
    let output = child.wait_with_output()?;
    let refusal = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Ok((!output.status.success()).then_some(refusal))
}

/// Adds a program, limits it through a shared rule set and takes it out again.
fn check_program(system: &System, peer: u32) -> Outcome<Vec<String>> {
    fs::create_dir_all(Path::new(APP).parent().ok_or("no folder")?)?;
    fs::copy(PROBE, APP)?;
    fs::write("/etc/apparmor.d/palladium-label", LABEL)?;
    load("/etc/apparmor.d/palladium-label")?;
    let mut problems = Vec::new();
    let mut expect = |stage: &str, arguments: &[&str], is_expected: bool| -> Outcome {
        let is_allowed = Command::new(APP)
            .args(arguments)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success();
        if is_allowed != is_expected {
            problems.push(format!("{stage}: {arguments:?} was {is_allowed}"));
        }
        Ok(())
    };
    let set = |rules: Value, revision| -> Outcome<Change> {
        Ok(Change::SaveSet(SavedSet {
            set: serde_json::from_value(
                json!({"name": "Default Rules", "is_default": true, "rules": rules}),
            )?,
            revision,
            accept_high_impact: false,
        }))
    };
    let accept = |change: &Change| -> Outcome {
        send(change)?.map_or(Ok(()), |refusal| Err(refusal.into()))
    };
    let photos = json!({"kind": "folder", "path": "/srv/photos", "access": "block"});
    let network = json!({"kind": "network", "access": "block"});
    let (peer, label) = (peer.to_string(), format!("{APP} (enforce)"));

    expect("before", &["label", "palladium-label (unconfined)"], true)?;
    accept(&set(json!([photos, network]), None)?)?;
    let starting: Vec<Rule> =
        serde_json::from_value(json!([{"kind": "set", "name": "Default Rules"}]))?;
    let addition = Change::Add(Addition {
        paths: vec![APP.to_owned()],
        set_revisions: system.set_revisions(&starting)?,
        rules: starting,
        accept_high_impact: false,
    });
    let unrelated = Change::Add(Addition {
        paths: vec![PROBE.to_owned()],
        rules: Vec::new(),
        set_revisions: Default::default(),
        accept_high_impact: false,
    });
    let summary = system.authorization_summary(&unrelated)?;
    if !send_reviewed(&addition, &summary)?
        .is_some_and(|error| error.contains("authorization summary changed"))
    {
        return Err("The helper accepted a summary for a different program".into());
    }
    accept(&addition)?;
    for (arguments, is_allowed) in [
        (&["label", &label][..], true),
        (&["run", "/srv/tool", "label", &label], true),
        (&["read", "/srv/photos/one"], false),
        (&["run", "/srv/tool", "read", "/srv/photos/one"], false),
        (&["socket", "inet", "stream"], false),
        (&["run", "/srv/tool", "socket", "inet6", "dgram"], false),
        (&["write", "/srv/other/three"], true),
        (&["connect", "palladium"], true),
        (&["listen", "offer"], true),
        (&["signal", &peer, "SIGCONT"], true),
        (&["trace", &peer], true),
        (&["userns"], true),
        (&["polling"], true),
        (&["own", "/srv/owned"], true),
        (&["mount", "/srv/mounted"], true),
        (&["unmount", "/srv/mounted"], true),
        (&["bind", "/srv/other", "/srv/mounted"], true),
        (&["unmount", "/srv/mounted"], true),
        (
            &[
                "run",
                "/usr/bin/dbus-send",
                "--bus=unix:path=/run/bus",
                "--print-reply",
                "--dest=org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus.ListNames",
            ],
            true,
        ),
    ] {
        expect("added", arguments, is_allowed)?;
    }

    let revision = system.sets().first().map(|stored| stored.revision.clone());
    accept(&set(json!([photos]), revision)?)?;
    expect("set changed", &["socket", "inet", "stream"], true)?;
    expect("set changed", &["read", "/srv/photos/one"], false)?;

    let profile = system
        .discover()
        .profiles
        .into_iter()
        .find(|profile| profile.app.as_deref() == Some(APP))
        .ok_or("the added program is not listed")?;
    let set_file = system.profiles.join("abstractions/palladium/default-rules");
    fs::remove_file(set_file)?;
    let missing = system.set_problems(std::slice::from_ref(&profile));
    if !missing
        .iter()
        .any(|set| set.missing && set.filename == "default-rules")
    {
        return Err("The missing rule set was not shown".into());
    }
    expect(
        "set file missing, current rules",
        &["read", "/srv/photos/one"],
        false,
    )?;
    accept(&set(json!([photos]), None)?)?;
    let filename = system.profiles.join(&profile.filename);
    load(filename.to_str().ok_or("invalid profile path")?)?;
    expect(
        "set recovered and reloaded",
        &["read", "/srv/photos/one"],
        false,
    )?;
    expect(
        "set recovered and reloaded",
        &["socket", "inet", "stream"],
        true,
    )?;
    accept(&Change::Remove(Removal {
        filename: profile.filename,
        revision: profile.revision,
    }))?;
    expect("removed", &["read", "/srv/photos/one"], true)?;
    expect("removed", &["label", "palladium-label (unconfined)"], true)?;
    Ok(problems)
}

/// Prints the messages of the kernel the way `journalctl --output=json` does.
fn print_log() -> Outcome {
    let mut log = fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open("/dev/kmsg")?;
    let mut record = [0; 8192];
    // Reading past the last message fails, because nothing waits for the next one.
    while let Ok(length) = log.read(&mut record) {
        let record = String::from_utf8_lossy(&record[..length]);
        if let Some((_, message)) = record.split_once(';') {
            let message = message.lines().next().unwrap_or_default();
            writeln!(io::stdout(), "{}", json!({"MESSAGE": message}))?;
        }
    }
    Ok(())
}

/// Goes the way of a person with an app that does not work: watch it, allow what it needs, turn
/// its limits on, and off again.
fn check_denials() -> Outcome<Vec<String>> {
    let system = System {
        journal: "/init".into(),
        ..System::default()
    };
    install_profile("abi <abi/4.0>,", "")?;
    // The kernel logs only so many messages in a short time.
    thread::sleep(Duration::from_secs(6));
    let mut problems = Vec::new();
    let mut expect = |stage: &str, is_right: bool| {
        if !is_right {
            problems.push(stage.to_owned());
        }
    };
    let can_read = |file: &str| -> Outcome<bool> {
        let status = Command::new(PROBE)
            .args(["read", file])
            .stderr(Stdio::null())
            .status()?;
        Ok(status.success())
    };
    let find = |file: &str| {
        let title = format!("open {file}");
        let items = system.blocked().blocked.unwrap_or_default();
        items
            .into_iter()
            .find(|item| item.title == title && item.filename.as_deref() == Some(FILENAME))
    };
    let switch = |mode, status| -> Outcome<bool> {
        let refusal = send(&Change::Switch(Switch {
            filename: FILENAME.to_owned(),
            revision: system.show(FILENAME)?.revision,
            mode,
            accept_high_impact: true,
        }))?;
        Ok(refusal.is_none() && system.show(FILENAME)?.status == Some(status))
    };
    let (needed, other) = ("/srv/My Papers/needed", "/srv/My Papers/other");
    fs::create_dir_all("/srv/My Papers")?;
    fs::write(needed, "content")?;
    fs::write(other, "content")?;

    expect(
        "the profile starts on",
        system.show(FILENAME)?.status == Some(Status::On),
    );
    expect("watching", switch(Mode::Watch, Status::Watching)?);
    expect("read while watched", can_read(needed)?);
    let item = find(needed).ok_or("the log does not show the watched read")?;
    expect("logged as allowed", item.was_allowed);
    let rules: Vec<Rule> = item.fixes[0]
        .add
        .iter()
        .map(|line| line.rule.clone())
        .collect();
    expect("the fix applies", apply(&system, &json!(rules))?.is_none());
    expect("solved", find(needed).is_none());
    expect("enforcing", switch(Mode::Enforce, Status::On)?);
    expect("read what the fix allows", can_read(needed)?);
    expect("the rest stays blocked", !can_read(other)?);
    expect(
        "logged as blocked",
        find(other).is_some_and(|item| !item.was_allowed),
    );
    expect("off", switch(Mode::Off, Status::Off)?);
    expect("read without limits", can_read(other)?);
    expect("enforcing again", switch(Mode::Enforce, Status::On)?);
    expect("blocked again", !can_read(other)? && can_read(needed)?);
    expect(
        "rules removed",
        apply(&system, &json!([]))?.is_none() && !can_read(needed)?,
    );
    Ok(problems)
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
