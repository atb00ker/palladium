//! Applies changes to a temporary policy tree, with shell scripts in place of the parser and pkexec.

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use palladium_native::commit::Request;
use palladium_native::{Error, System};
use rustix::fs::{FlockOperation, Mode, OFlags};
use serde_json::{Value, json};
use tempfile::TempDir;

const FILENAME: &str = "usr.bin.notes";
const BASE: &str = "/usr/bin/notes {\n  #include if exists <local/usr.bin.notes>\n}\n";

/// Answers like the parser. `parser-hook` in the profile folder can act on each step first.
const PARSER: &str = r#"#!/bin/sh
step=load
for option in "$@"; do
  case $option in -N) step=names ;; -S) step=compile ;; esac
done
cat > .input
if [ -x ./parser-hook ]; then ./parser-hook "$step" || exit 1; fi
case $step in
  names) echo /usr/bin/notes ;;
  compile) cat .input ;;
  load) cat .input >> loaded ;;
esac
"#;

struct Machine {
    folder: TempDir,
    system: System,
}

impl Machine {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        let system = System {
            profiles: root.join("profiles"),
            security: root.join("kernel"),
            enabled: root.join("enabled"),
            parsers: vec![root.join("parser")],
            lock: root.join("lock"),
            pkexec: root.join("pkexec"),
            helper: root.join("apply"),
        };
        fs::create_dir_all(system.profiles.join("local")).unwrap();
        fs::create_dir_all(system.security.join("features/file")).unwrap();
        fs::write(
            system.security.join("profiles"),
            "/usr/bin/notes (enforce)\n",
        )
        .unwrap();
        fs::write(system.profiles.join(FILENAME), BASE).unwrap();
        write_script(&system.parsers[0], PARSER);
        Self { folder, system }
    }

    fn local(&self) -> PathBuf {
        self.system.profiles.join("local").join(FILENAME)
    }

    fn hook(&self, script: &str) {
        write_script(&self.system.profiles.join("parser-hook"), script);
    }

    fn loaded(&self) -> String {
        fs::read_to_string(self.system.profiles.join("loaded")).unwrap_or_default()
    }

    fn request(&self, rules: Value) -> Request {
        Request {
            filename: FILENAME.to_owned(),
            revision: self
                .system
                .show(FILENAME)
                .map(|profile| profile.revision)
                .unwrap_or_default(),
            rules: serde_json::from_value(rules).unwrap(),
            accept_high_impact: false,
        }
    }

    fn submit(&self, request: &Request) -> Result<(), String> {
        self.system
            .apply_request(&serde_json::to_vec(request).unwrap())
            .map_err(|error| error.to_string())
    }

    fn change(&self, rules: Value) -> Result<(), String> {
        self.submit(&self.request(rules))
    }
}

fn write_script(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

fn report() -> Value {
    json!([{"kind": "file", "path": "/srv/report", "access": "read"}])
}

#[test]
fn applies_and_removes_a_rule() {
    let machine = Machine::new();
    machine.change(report()).unwrap();
    assert_eq!(
        json!(machine.system.show(FILENAME).unwrap().rules),
        report()
    );
    assert!(machine.loaded().contains("\"/srv/report\" r,"));
    assert_eq!(
        fs::metadata(machine.local()).unwrap().permissions().mode() & 0o777,
        0o644
    );
    machine.change(json!([])).unwrap();
    assert!(!machine.local().exists());
    assert_eq!(
        fs::read_to_string(machine.system.profiles.join(FILENAME)).unwrap(),
        BASE
    );
}

#[test]
fn keeps_administrator_content_and_permissions() {
    let machine = Machine::new();
    fs::write(machine.local(), "/existing rw,").unwrap();
    fs::set_permissions(machine.local(), Permissions::from_mode(0o640)).unwrap();
    machine.change(report()).unwrap();
    assert!(
        fs::read_to_string(machine.local())
            .unwrap()
            .starts_with("/existing rw,")
    );
    machine.change(json!([])).unwrap();
    assert_eq!(
        fs::read_to_string(machine.local()).unwrap(),
        "/existing rw,"
    );
    assert_eq!(
        fs::metadata(machine.local()).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn refuses_stale_and_concurrent_edits() {
    let machine = Machine::new();
    let stale = machine.request(report());
    fs::write(
        machine.system.profiles.join(FILENAME),
        format!("# edit\n{BASE}"),
    )
    .unwrap();
    assert!(machine.submit(&stale).unwrap_err().contains("Another edit"));

    machine.hook("#!/bin/sh\nif [ $1 = compile ]; then echo '# new' > local/usr.bin.notes; fi\n");
    assert!(
        machine
            .change(report())
            .unwrap_err()
            .contains("during review")
    );
    assert_eq!(fs::read_to_string(machine.local()).unwrap(), "# new\n");
}

#[test]
fn refuses_a_second_change_at_once() {
    let machine = Machine::new();
    let flags = OFlags::CREATE | OFlags::WRONLY;
    let lock = rustix::fs::open(&machine.system.lock, flags, Mode::RUSR | Mode::WUSR).unwrap();
    rustix::fs::flock(&lock, FlockOperation::LockExclusive).unwrap();
    let payload = serde_json::to_vec(&machine.request(report())).unwrap();
    assert!(matches!(
        machine.system.apply_request(&payload),
        Err(Error::Busy)
    ));
}

#[test]
fn leaves_everything_alone_when_compiling_fails() {
    let machine = Machine::new();
    machine.hook("#!/bin/sh\n[ $1 != compile ]\n");
    assert!(machine.change(report()).unwrap_err().contains("rejected"));
    assert!(!machine.local().exists());
    assert_eq!(machine.loaded(), "");

    machine
        .hook("#!/bin/sh\n[ $1 != compile ] || { echo 'dbus rules not enforced' >&2; exit 1; }\n");
    assert!(
        machine
            .change(report())
            .unwrap_err()
            .contains("does not enforce")
    );
}

#[test]
fn restores_the_previous_policy_when_loading_fails() {
    let machine = Machine::new();
    fs::write(machine.local(), "# existing").unwrap();
    machine.hook("#!/bin/sh\n[ $1 != load ] || ! grep -q /srv/report .input\n");
    assert!(machine.change(report()).unwrap_err().contains("restored"));
    assert_eq!(fs::read_to_string(machine.local()).unwrap(), "# existing");
    assert_eq!(machine.loaded(), BASE);

    machine.hook("#!/bin/sh\n[ $1 != load ]\n");
    assert!(
        machine
            .change(report())
            .unwrap_err()
            .contains("Recovery incomplete")
    );
    assert_eq!(fs::read_to_string(machine.local()).unwrap(), "# existing");
}

#[test]
fn follows_kernel_mode_and_features() {
    let machine = Machine::new();
    let block = json!([{"kind": "network", "access": "block"}]);
    assert!(
        machine
            .change(block.clone())
            .unwrap_err()
            .contains("socket")
    );
    let folder = machine.system.security.join("features/network_v8");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("af_mask"), "inet inet6\n").unwrap();
    machine.change(block).unwrap();
    fs::write(
        machine.system.security.join("profiles"),
        "/usr/bin/notes (complain)\n",
    )
    .unwrap();
    assert!(
        machine
            .change(json!([]))
            .unwrap_err()
            .contains("enforce mode")
    );
}

#[test]
fn refuses_dbus_rules_without_unix_mediation() {
    let machine = Machine::new();
    for (feature, words) in [
        ("dbus/mask", "acquire send receive"),
        ("network_v9/af_unix", "yes"),
    ] {
        let path = machine.system.security.join("features").join(feature);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, words).unwrap();
    }
    let own = json!([
        {"kind": "dbus", "bus": "session", "action": "own", "name": "org.example.Notes", "access": "block"}
    ]);
    machine.hook("#!/bin/sh\n[ $1 != compile ] || ! grep -q '^unix' .input || { echo 'downgrading' >&2; exit 1; }\n");
    assert!(
        machine
            .change(own.clone())
            .unwrap_err()
            .contains("does not enforce")
    );
    assert!(!machine.local().exists());
    machine.hook("#!/bin/sh\n");
    machine.change(own).unwrap();
}

#[test]
fn needs_confirmation_for_new_high_impact_rules() {
    let machine = Machine::new();
    let shell = json!({"kind": "execute", "path": "/bin/sh", "transition": "unconfined"});
    let mut request = machine.request(json!([shell]));
    assert!(machine.submit(&request).unwrap_err().contains("Confirm"));
    request.accept_high_impact = true;
    machine.submit(&request).unwrap();
    machine
        .change(json!([shell, report()[0]]))
        .expect("the shell rule was confirmed before");
}

#[test]
fn checks_named_profiles_and_abstractions() {
    let machine = Machine::new();
    let run = json!([{"kind": "execute", "path": "/bin/sh", "transition": "profile", "profile": "shell"}]);
    assert!(
        machine
            .change(run.clone())
            .unwrap_err()
            .contains("not loaded")
    );
    let loaded = "/usr/bin/notes (enforce)\nshell (complain)\n";
    fs::write(machine.system.security.join("profiles"), loaded).unwrap();
    machine.change(run).unwrap();

    let abstractions = machine.system.profiles.join("abstractions");
    fs::create_dir(&abstractions).unwrap();
    let mut request = machine.request(json!([{"kind": "abstraction", "name": "fonts"}]));
    request.accept_high_impact = true;
    assert!(
        machine
            .submit(&request)
            .unwrap_err()
            .contains("not installed")
    );
    fs::write(abstractions.join("fonts"), "/usr/share/fonts/** r,\n").unwrap();
    fs::set_permissions(abstractions.join("fonts"), Permissions::from_mode(0o666)).unwrap();
    assert!(machine.submit(&request).unwrap_err().contains("ownership"));
    fs::set_permissions(abstractions.join("fonts"), Permissions::from_mode(0o644)).unwrap();
    machine.submit(&request).unwrap();
}

#[test]
fn accepts_only_the_profile_and_its_children() {
    let machine = Machine::new();
    for (names, is_accepted) in [
        ("/usr/bin/notes\n/usr/bin/notes//hat", true),
        ("/usr/bin/notes\nother", false),
        ("other", false),
        ("", false),
    ] {
        let script = PARSER.replace("echo /usr/bin/notes", &format!("echo '{names}'"));
        write_script(&machine.system.parsers[0], &script);
        assert_eq!(machine.change(report()).is_ok(), is_accepted, "{names}");
    }
}

#[test]
fn refuses_untrusted_files() {
    let machine = Machine::new();
    let request = machine.request(report());
    symlink(machine.system.profiles.join(FILENAME), machine.local()).unwrap();
    assert!(machine.submit(&request).is_err());
    fs::remove_file(machine.local()).unwrap();
    fs::hard_link(machine.system.profiles.join(FILENAME), machine.local()).unwrap();
    assert!(machine.submit(&request).unwrap_err().contains("one link"));
    fs::remove_file(machine.local()).unwrap();
    let local = machine.system.profiles.join("local");
    fs::set_permissions(&local, Permissions::from_mode(0o777)).unwrap();
    assert!(machine.submit(&request).unwrap_err().contains("ownership"));
    assert_eq!(machine.loaded(), "");
}

#[test]
fn refuses_malformed_requests() {
    let machine = Machine::new();
    for payload in ["", "[]", "{}", &"[".repeat(2000), &"x".repeat(200_000)] {
        assert!(machine.system.apply_request(payload.as_bytes()).is_err());
    }
    let mut request = json!(machine.request(report()));
    request["command"] = json!("id");
    assert!(
        machine
            .system
            .apply_request(request.to_string().as_bytes())
            .is_err()
    );
}

#[test]
fn reports_authorization_results() {
    let machine = Machine::new();
    let request = machine.request(report());
    for (script, message) in [
        ("exit 126", "cancelled"),
        ("exit 127", "Authorization failed"),
        (
            "cat > /dev/null; echo 'Reload failed.'; exit 1",
            "Reload failed.",
        ),
        ("exit 1", "Refresh and check"),
        ("cat > /dev/null", "changed after applying"),
    ] {
        write_script(&machine.system.pkexec, &format!("#!/bin/sh\n{script}\n"));
        let error = machine.system.apply(&request).unwrap_err().to_string();
        assert!(error.contains(message), "{error}");
    }
    assert!(!machine.local().exists());
}

#[test]
fn discovers_editable_profiles_first() {
    let machine = Machine::new();
    fs::write(
        machine.system.profiles.join("browser"),
        "profile browser flags=(unconfined) {\n}\n",
    )
    .unwrap();
    let discovery = machine.system.discover();
    let [notes, browser] = discovery.profiles.as_slice() else {
        panic!("{discovery:?}");
    };
    assert_eq!((&*notes.name, &notes.problem), ("/usr/bin/notes", &None));
    assert!(browser.problem.is_some() && browser.sources.contains("unconfined"));
    assert!(discovery.problem.unwrap().contains("enabled"));
    fs::write(&machine.system.enabled, "Y\n").unwrap();
    assert!(
        machine
            .system
            .discover()
            .problem
            .unwrap()
            .contains("Install")
    );
    write_script(&machine.system.pkexec, "");
    write_script(&machine.system.helper, "");
    assert_eq!(machine.system.discover().problem, None);
    machine.system.check(&machine.request(report())).unwrap();
    assert!(!machine.local().exists());
    assert!(machine.folder.path().exists());
}
