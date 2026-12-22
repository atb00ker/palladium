//! Applies changes to a temporary policy tree, with shell scripts in place of the parser and pkexec.

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use palladium_domain::app::App;
use palladium_domain::rule::Impact;
use palladium_native::applications::Origin;
use palladium_native::change::{Addition, Change, Removal, SavedSet};
use palladium_native::commit::Request;
use palladium_native::{Error, System};
use rustix::fs::{FlockOperation, Mode, OFlags};
use serde_json::{Value, json};
use tempfile::TempDir;

const FILENAME: &str = "usr.bin.notes";
const BASE: &str = "/usr/bin/notes {\n  #include if exists <local/usr.bin.notes>\n}\n";

/// Answers like the parser. `parser-hook` in the profile folder can act on each step first.
const PARSER: &str = r#"#!/bin/sh
added() { sed -n 's/^profile "\([^"]*\)".*/\1/p' .input; }
step=load
for option in "$@"; do
  case $option in -N) step=names ;; -S) step=compile ;; -R) step=unload ;; --Werror=*) step=verify ;; esac
done
cat > .input
if [ -x ./parser-hook ]; then ./parser-hook "$step" || exit 1; fi
case $step in
  names) if grep -q '^profile "' .input; then added; else echo /usr/bin/notes; fi ;;
  compile) cat .input ;;
  load) cat .input >> loaded; added | sed 's/$/ (enforce)/' >> ../kernel/profiles ;;
  unload) grep -vxF "$(added) (enforce)" ../kernel/profiles > .rest; cat .rest > ../kernel/profiles ;;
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
            applications: vec![root.join("applications")],
            package_query: root.join("dpkg-query"),
            package_states: root.join("extended_states"),
        };
        fs::create_dir_all(system.profiles.join("local")).unwrap();
        fs::create_dir(system.profiles.join("abstractions")).unwrap();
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
        self.send(&Change::Edit(request.clone()))
    }

    fn send(&self, change: &Change) -> Result<(), String> {
        self.system
            .apply_request(&serde_json::to_vec(change).unwrap())
            .map_err(|error| error.to_string())
    }

    /// Puts a program in the temporary folder and returns its path.
    fn program(&self, name: &str) -> String {
        let path = self.folder.path().canonicalize().unwrap().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        write_script(&path, "#!/bin/sh\n");
        path.to_str().unwrap().to_owned()
    }

    fn add(&self, paths: &[&str], rules: Value) -> Result<(), String> {
        self.send(&Change::Add(Addition {
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
            rules: serde_json::from_value(rules).unwrap(),
            accept_high_impact: false,
        }))
    }

    fn save(&self, set: Value, revision: Option<String>) -> Result<(), String> {
        self.send(&Change::SaveSet(SavedSet {
            set: serde_json::from_value(set).unwrap(),
            revision,
            accept_high_impact: false,
        }))
    }

    fn change(&self, rules: Value) -> Result<(), String> {
        self.submit(&self.request(rules))
    }
}

fn write_script(path: &Path, script: &str) {
    // Another test may start a process at any moment. It would inherit a file this process has open
    // for writing, and Linux refuses to run such a file. So a separate process writes the script.
    let status = Command::new("/bin/sh")
        .args(["-c", r#"printf %s "$2" > "$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .arg(script)
        .status()
        .unwrap();
    assert!(status.success());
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
    let payload = serde_json::to_vec(&Change::Edit(machine.request(report()))).unwrap();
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
        .hook("#!/bin/sh\n[ $1 != verify ] || { echo 'dbus rules not enforced' >&2; exit 1; }\n");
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
    machine.hook("#!/bin/sh\n[ $1 != verify ] || ! grep -q '^unix' .input || { echo 'downgrading' >&2; exit 1; }\n");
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
    let load = |shell: &str| {
        let loaded = format!("/usr/bin/notes (enforce)\nshell ({shell})\n");
        fs::write(machine.system.security.join("profiles"), loaded).unwrap();
    };
    for mode in ["complain", "unconfined"] {
        load(mode);
        let refusal = machine.change(run.clone()).unwrap_err();
        assert!(refusal.contains("limits nothing"));
    }
    load("enforce");
    machine.change(run).unwrap();

    // Without a name the kernel picks the profile of the program.
    let own = json!([{"kind": "execute", "path": "/srv/tool", "transition": "profile"}]);
    machine.change(own.clone()).unwrap();
    machine.change(json!([])).unwrap();
    let vendor = "profile shell /srv/tool flags=(unconfined) {\n}\n";
    fs::write(machine.system.profiles.join("vendor"), vendor).unwrap();
    load("unconfined");
    let refusal = machine.change(own.clone()).unwrap_err();
    assert!(refusal.contains("limits nothing"));
    load("enforce");
    machine.change(own).unwrap();

    let abstractions = machine.system.profiles.join("abstractions");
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

#[test]
fn ignores_what_the_kernel_leaves_out_of_vendor_rules() {
    let machine = Machine::new();
    let vendor = BASE.replace("{\n", "{\n  unix,\n");
    fs::write(machine.system.profiles.join(FILENAME), vendor).unwrap();
    machine.hook("#!/bin/sh\n[ $1 != verify ] || ! grep -q unix .input || { echo 'downgrading' >&2; exit 1; }\n");
    machine.change(report()).unwrap();
}

#[test]
fn adds_and_removes_programs() {
    let machine = Machine::new();
    let paths = [
        machine.program("apps/My Editor (2).AppImage"),
        machine.program("apps/player"),
    ];
    let paths = [&*paths[0], &*paths[1]];
    machine.add(&paths, report()).unwrap();
    for path in paths {
        let filename = App::new(path).unwrap().filename();
        let profile = machine.system.show(&filename).unwrap();
        assert_eq!(profile.app.as_deref(), Some(path));
        assert_eq!(json!(profile.rules), report());
        assert!(
            machine
                .add(&[path], json!([]))
                .unwrap_err()
                .contains("already covered")
        );
        let removal = |revision: &str| {
            Change::Remove(Removal {
                filename: filename.clone(),
                revision: revision.to_owned(),
            })
        };
        assert!(
            machine
                .send(&removal("old"))
                .unwrap_err()
                .contains("Another edit")
        );
        machine.send(&removal(&profile.revision)).unwrap();
        assert!(!machine.system.profiles.join(&filename).exists());
        assert!(
            !machine
                .system
                .profiles
                .join("local")
                .join(&filename)
                .exists()
        );
    }
    let vendor = Change::Remove(Removal {
        filename: FILENAME.to_owned(),
        revision: machine.request(json!([])).revision,
    });
    assert!(machine.send(&vendor).unwrap_err().contains("did not add"));
}

#[test]
fn leaves_nothing_behind_when_adding_fails() {
    let machine = Machine::new();
    let paths = [machine.program("one"), machine.program("two")];
    let kernel = fs::read_to_string(machine.system.security.join("profiles")).unwrap();
    machine.hook("#!/bin/sh\n[ $1 != load ] || ! grep -q '/two\"' .input\n");
    assert!(
        machine
            .add(&[&paths[0], &paths[1]], json!([]))
            .unwrap_err()
            .contains("restored")
    );
    assert_eq!(
        fs::read_to_string(machine.system.security.join("profiles")).unwrap(),
        kernel
    );
    for folder in ["", "local"] {
        let left = fs::read_dir(machine.system.profiles.join(folder)).unwrap();
        assert!(left.flatten().all(|entry| {
            !entry
                .file_name()
                .to_string_lossy()
                .starts_with("palladium.")
        }));
    }
}

#[test]
fn refuses_programs_it_should_not_limit() {
    let machine = Machine::new();
    let program = machine.program("tool");
    let link = machine.folder.path().canonicalize().unwrap().join("link");
    symlink(&program, &link).unwrap();
    let refusal = |path: &str| machine.add(&[path], json!([])).unwrap_err();
    assert!(refusal(link.to_str().unwrap()).contains("not a program"));
    assert!(refusal("/missing").contains("not a program"));
    fs::set_permissions(&program, Permissions::from_mode(0o4755)).unwrap();
    assert!(refusal(&program).contains("lock you out"));
    fs::set_permissions(&program, Permissions::from_mode(0o755)).unwrap();
    let shell = fs::canonicalize("/bin/sh").unwrap();
    assert!(refusal(shell.to_str().unwrap()).contains("lock you out"));
    let namesake = machine.program("games/fish");
    machine.add(&[&namesake], json!([])).unwrap();

    let vendor = machine.system.profiles.join("vendor");
    fs::write(
        &vendor,
        format!("profile tool {program} flags=(complain) {{\n}}\n"),
    )
    .unwrap();
    assert!(refusal(&program).contains("covered by vendor"));
    fs::write(
        &vendor,
        format!("profile tool {program} flags=(unconfined) {{\n}}\n"),
    )
    .unwrap();
    machine.add(&[&program], json!([])).unwrap();
}

#[test]
fn asks_again_when_a_risky_rule_set_reaches_another_app() {
    let machine = Machine::new();
    let set = json!({"name": "Risky", "rules": [
        {"kind": "execute", "path": "/srv/tool", "transition": "unconfined"}
    ]});
    machine
        .send(&Change::SaveSet(SavedSet {
            set: serde_json::from_value(set).unwrap(),
            revision: None,
            accept_high_impact: true,
        }))
        .unwrap();
    let uses = json!([{"kind": "set", "name": "Risky"}]);
    let program = machine.program("tool");
    assert!(
        machine
            .add(&[&program], uses.clone())
            .unwrap_err()
            .contains("Confirm")
    );
    let mut request = machine.request(uses);
    assert!(machine.submit(&request).unwrap_err().contains("Confirm"));
    assert_eq!(
        machine.system.review(&request.rules[0]).impact,
        Impact::High
    );
    request.accept_high_impact = true;
    machine.submit(&request).unwrap();
}

#[test]
fn knows_a_rule_set_by_one_name() {
    let machine = Machine::new();
    let set = |name: &str| json!({"name": name, "rules": report()});
    machine.save(set("Private Files"), None).unwrap();
    assert!(
        machine
            .change(json!([{"kind": "set", "name": "private-files"}]))
            .unwrap_err()
            .contains("called Private Files")
    );
    let revision = machine.system.sets()[0].revision.clone();
    assert!(
        machine
            .save(set("private files"), Some(revision))
            .unwrap_err()
            .contains("already exists")
    );
}

#[test]
fn shares_a_rule_set_between_programs() {
    let machine = Machine::new();
    let program = machine.program("tool");
    let set = |access: &str| {
        json!({"name": "Private Files", "is_default": true, "rules": [
            {"kind": "file", "path": "/srv/report", "access": access}
        ]})
    };
    machine.save(set("block"), None).unwrap();
    assert!(
        machine
            .save(set("read"), None)
            .unwrap_err()
            .contains("already exists")
    );
    let uses = json!([{"kind": "set", "name": "Private Files"}]);
    machine.add(&[&program], uses.clone()).unwrap();
    machine.change(uses).unwrap();
    assert!(
        fs::read_to_string(machine.local())
            .unwrap()
            .ends_with("include <abstractions/palladium/private-files>\n")
    );

    let [stored] = &machine.system.sets()[..] else {
        panic!("one set");
    };
    machine
        .save(set("read"), Some(stored.revision.clone()))
        .unwrap();
    assert_eq!(machine.loaded().matches("\"/srv/report\" r,").count(), 2);
    assert!(
        machine
            .save(set("block"), Some(stored.revision.clone()))
            .unwrap_err()
            .contains("Another edit")
    );

    let revision = machine.system.sets()[0].revision.clone();
    machine.hook("#!/bin/sh\n[ $1 != load ] || ! grep -q 'audit deny' .input\n");
    assert!(
        machine
            .save(set("block"), Some(revision.clone()))
            .unwrap_err()
            .contains("restored")
    );
    assert_eq!(machine.system.sets()[0].revision, revision);

    let removal = Change::RemoveSet(Removal {
        filename: "private-files".to_owned(),
        revision,
    });
    assert!(
        machine
            .send(&removal)
            .unwrap_err()
            .contains("/usr/bin/notes")
    );
    machine.change(json!([])).unwrap();
    let app = App::new(&program).unwrap().filename();
    let edit = Request {
        revision: machine.system.show(&app).unwrap().revision,
        filename: app,
        ..machine.request(json!([]))
    };
    machine.submit(&edit).unwrap();
    machine.send(&removal).unwrap();
    assert!(machine.system.sets().is_empty());
}

#[test]
fn tells_chosen_applications_from_the_system() {
    let machine = Machine::new();
    let entries = &machine.system.applications[0];
    fs::create_dir(entries).unwrap();
    let mut owners = String::new();
    for (name, package) in [
        ("editor", "editor"),
        ("viewer", "viewer"),
        ("tool", "tool"),
        ("disks", "disks"),
        ("portable", ""),
    ] {
        let path = machine.program(&format!("bin/{name}"));
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=The {name}\nExec=env A=1 \"{path}\" %U\n[Desktop Action x]\nName=Other\n"
        );
        fs::write(entries.join(format!("{name}.desktop")), &entry).unwrap();
        // Another entry on the same program, as each part of an office suite has.
        let part = entry.replace(&format!("The {name}"), &format!("The {name} Part"));
        fs::write(entries.join(format!("{name}-part.desktop")), part).unwrap();
        if !package.is_empty() {
            owners.push_str(&format!("{package}:amd64: {path}\n"));
        }
    }
    fs::write(
        entries.join("hidden.desktop"),
        "[Desktop Entry]\nType=Application\nName=Hidden\nNoDisplay=true\nExec=/bin/sh\n",
    )
    .unwrap();
    let packages = "editor\toptional\teditors\t, \nviewer\timportant\tx11\t, \ntool\toptional\tx11\t, \ndesktop\toptional\tmetapackages\tdisks (>= 1) | other, \n";
    write_script(
        &machine.system.package_query,
        &format!(
            "#!/bin/sh\nif [ $1 = -S ]; then cat <<'END'\n{owners}END\nexit 1; fi\ncat <<'END'\n{packages}END\n"
        ),
    );
    fs::write(
        &machine.system.package_states,
        "Package: tool\nArchitecture: amd64\nAuto-Installed: 1\n\nPackage: editor\nAuto-Installed: 0\n",
    )
    .unwrap();
    let editor = machine.program("bin/editor");
    fs::write(
        machine.system.profiles.join("stub"),
        format!("profile editor {editor} flags=(unconfined) {{\n}}\n"),
    )
    .unwrap();
    machine
        .add(&[&machine.program("bin/disks")], json!([]))
        .unwrap();

    let found = machine.system.applications();
    let origins: Vec<(&str, Origin)> = found
        .unprotected
        .iter()
        .map(|item| (item.name.as_str(), item.origin))
        .collect();
    assert_eq!(
        origins,
        [
            ("The editor", Origin::User),
            ("The portable", Origin::User),
            ("The tool", Origin::System),
            ("The viewer", Origin::System),
        ]
    );
    assert_eq!(found.subjects["stub"].name.as_deref(), Some("The editor"));
    assert_eq!(found.subjects["stub"].origin, Origin::User);
    assert!(!found.subjects["stub"].is_limiting);
    assert!(!found.subjects[FILENAME].is_limiting, "not installed");
    let disks = App::new(&machine.program("bin/disks")).unwrap().filename();
    assert_eq!(found.subjects[&disks].origin, Origin::System);
    assert!(found.subjects[&disks].is_limiting);
}
