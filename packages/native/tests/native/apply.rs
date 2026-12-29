//! Changes to rules, apps and rule sets.

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};

use palladium_domain::app::App;
use palladium_domain::rule::Impact;
use palladium_native::Error;
use palladium_native::applications::Origin;
use palladium_native::change::{Addition, Change, Removal, SavedSet};
use palladium_native::commit::Request;
use rustix::fs::{FlockOperation, Mode, OFlags};
use serde_json::json;

use crate::machine::{BASE, FILENAME, Machine, PARSER, report, write_script};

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
    assert_eq!(
        fs::read_to_string(machine.local()).unwrap(),
        "\n# Palladium rules v1 new []\n"
    );
    assert!(machine.system.show(FILENAME).unwrap().rules.is_empty());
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
        "/existing rw,\n# Palladium rules v1 existing []\n"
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
        machine.system.apply_request(&payload, ""),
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
            .contains("not active")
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
        assert!(
            machine
                .system
                .apply_request(payload.as_bytes(), "")
                .is_err()
        );
    }
    let mut request = json!(machine.request(report()));
    request["command"] = json!("id");
    assert!(
        machine
            .system
            .apply_request(request.to_string().as_bytes(), "")
            .is_err()
    );
}

#[test]
fn rejects_an_approval_description_for_a_different_app() {
    let machine = Machine::new();
    let change = |name| {
        Change::Add(Addition {
            paths: vec![machine.program(name)],
            rules: Vec::new(),
            set_revisions: Default::default(),
            accept_high_impact: false,
        })
    };
    let summary = machine
        .system
        .authorization_summary(&change("first"))
        .unwrap();
    let payload = serde_json::to_vec(&change("second")).unwrap();
    for rejected in ["", &summary] {
        let error = machine
            .system
            .apply_request(&payload, rejected)
            .unwrap_err();
        assert!(
            error.to_string().contains("authorization summary changed"),
            "{error}"
        );
        assert!(machine.loaded().is_empty());
    }
}

#[test]
fn describes_removing_limits_without_showing_rule_paths() {
    let machine = Machine::new();
    machine
        .change(json!([{"kind":"file","path":"/srv/private/reports","access":"block"}]))
        .unwrap();
    let change = Change::Edit(machine.request(json!([])));
    let summary = machine.system.authorization_summary(&change).unwrap();
    assert!(summary.contains("notes"));
    assert!(summary.contains("remove restrictions"));
    assert!(!summary.contains("/srv/private"));
}

#[test]
fn reports_authorization_results() {
    let machine = Machine::new();
    machine.install_compatible_helper();
    let request = machine.request(report());
    for (script, message) in [
        ("exit 126", "cancelled"),
        ("exit 127", "If the prompt was missing"),
        (
            "cat > /dev/null; echo 'Reload failed.'; exit 1",
            "Reload failed.",
        ),
        ("exit 1", "Refresh and check"),
        // Cargo sets this one, as an AppImage sets the path of its libraries.
        (
            r#"[ -z "$CARGO_MANIFEST_DIR" ] && echo 'Clean.'; exit 1"#,
            "Clean.",
        ),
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
    machine.install_compatible_helper();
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
fn refuses_to_add_or_edit_an_app_with_an_unreviewed_set_revision() {
    let machine = Machine::new();
    let program = machine.program("reader");
    let set = |path| json!({"name":"Shared Files","rules":[{"kind":"file","path":path,"access":"block"}]});
    machine.save(set("/srv/first"), None).unwrap();
    let rules = json!([{"kind":"set","name":"Shared Files"}]);
    let request = machine.request(rules);
    let addition = Addition {
        paths: vec![program],
        rules: request.rules.clone(),
        set_revisions: request.set_revisions.clone(),
        accept_high_impact: false,
    };
    let revision = machine.system.sets()[0].revision.clone();
    machine.save(set("/srv/second"), Some(revision)).unwrap();
    let error = machine.send(&Change::Add(addition)).unwrap_err();
    assert!(
        error.contains("Review the current rules in Shared Files"),
        "{error}"
    );
    let error = machine.submit(&request).unwrap_err();
    assert!(
        error.contains("Review the current rules in Shared Files"),
        "{error}"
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
fn normalizes_an_external_menu_name_and_keeps_its_program_path() {
    let machine = Machine::new();
    let entries = &machine.system.applications[0];
    fs::create_dir(entries).unwrap();
    let path = machine.program("reader");
    let tail = "Long".repeat(60);
    fs::write(entries.join("reader.desktop"), format!("[Desktop Entry]\nType=Application\nName=Notes\u{2028}for\u{3164} {tail}\nExec=\"{path}\"\n")).unwrap();
    let found = machine.system.applications();
    let app = found
        .unprotected
        .iter()
        .find(|app| app.path == path)
        .unwrap();
    assert_eq!(app.desktop_id.as_deref(), Some("reader"));
    assert!(app.name.starts_with("Notes for Long"));
    assert_eq!(app.name.chars().count(), 80);
    assert!(!app.name.contains(['\u{2028}', '\u{3164}']));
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
    assert!(
        found.subjects["stub"].desktop_id.is_none(),
        "shared launcher path"
    );
    assert_eq!(found.subjects["stub"].origin, Origin::User);
    assert!(!found.subjects["stub"].is_limiting);
    assert!(!found.subjects[FILENAME].is_limiting, "not installed");
    let disks = App::new(&machine.program("bin/disks")).unwrap().filename();
    assert_eq!(found.subjects[&disks].origin, Origin::System);
    assert!(found.subjects[&disks].is_limiting);
}

#[test]
fn reuses_only_a_palladium_owned_orphan() {
    let machine = Machine::new();
    let program = machine.program("editor");
    let file = App::new(&program).unwrap().filename();
    let vendor = machine.system.profiles.join(&file);
    let local = machine.system.profiles.join("local").join(&file);
    machine.add(&[&program], report()).unwrap();
    let previous = fs::read(&local).unwrap();
    fs::remove_file(&vendor).unwrap();
    machine.add(&[&program], report()).unwrap();
    assert_eq!(fs::read(&local).unwrap(), previous);

    fs::remove_file(&vendor).unwrap();
    fs::write(&local, "# Administrator's policy\n").unwrap();
    let error = machine.add(&[&program], report()).unwrap_err();
    assert!(error.contains("administrator"));
    assert_eq!(
        fs::read_to_string(&local).unwrap(),
        "# Administrator's policy\n"
    );
    assert!(!vendor.exists());
}

#[test]
fn finds_saved_rules_after_a_profile_rename() {
    let machine = Machine::new();
    machine.change(report()).unwrap();
    let bytes = fs::read(machine.local()).unwrap();
    fs::remove_file(machine.system.profiles.join(FILENAME)).unwrap();
    fs::write(
        machine.system.profiles.join("notes"),
        BASE.replace("local/usr.bin.notes", "local/notes"),
    )
    .unwrap();
    fs::write(
        machine.system.profiles.join("local/administrator"),
        "# Custom rules\n",
    )
    .unwrap();
    let discovery = machine.system.discover();
    let found = machine.system.orphan_rules(&discovery.profiles);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].filename, FILENAME);
    assert_eq!(found[0].rules.len(), 1);
    assert_eq!(found[0].suggested_profiles, ["notes"]);
    assert_eq!(fs::read(machine.local()).unwrap(), bytes);
}

#[test]
fn reports_and_recreates_a_missing_set_without_reloading() {
    let machine = Machine::new();
    let set = json!({"name":"Shared Files","rules":[{"kind":"file","path":"/srv/report","access":"read"}]});
    machine.save(set.clone(), None).unwrap();
    machine
        .change(json!([{"kind":"set","name":"Shared Files"}]))
        .unwrap();
    let file = machine
        .system
        .profiles
        .join("abstractions/palladium/shared-files");
    fs::remove_file(&file).unwrap();
    let discovery = machine.system.discover();
    let problems = machine.system.set_problems(&discovery.profiles);
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].filename, "shared-files");
    assert!(problems[0].missing);
    assert_eq!(problems[0].profiles, [FILENAME]);

    machine.hook("#!/bin/sh\nif [ \"$1\" = compile ]; then ! grep -q 'include <abstractions/palladium/shared-files>' .input; fi\n");
    let loaded = machine.loaded();
    machine.save(set, None).unwrap();
    assert!(fs::read_to_string(file).unwrap().contains("/srv/report"));
    assert_eq!(loaded, machine.loaded());
    assert!(machine.system.set_problems(&discovery.profiles).is_empty());
}

#[test]
fn explains_an_externally_edited_set() {
    let machine = Machine::new();
    machine
        .save(json!({"name":"Shared Files","rules":[]}), None)
        .unwrap();
    let file = machine
        .system
        .profiles
        .join("abstractions/palladium/shared-files");
    fs::write(&file, "# Administrator's rules\n").unwrap();
    let problems = machine.system.set_problems(&[]);
    assert!(machine.system.sets().is_empty());
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].filename, "shared-files");
    assert!(!problems[0].missing);
    assert!(problems[0].reason.contains("edited outside"));
    assert_eq!(
        fs::read_to_string(file).unwrap(),
        "# Administrator's rules\n"
    );
}

#[test]
fn checks_an_uneditable_set_consumer_before_saving() {
    let machine = Machine::new();
    let set = |path| json!({"name":"Shared","rules":[{"kind":"file","path":path,"access":"read"}]});
    machine.save(set("/srv/original"), None).unwrap();
    machine
        .change(json!([{"kind":"set","name":"Shared"}]))
        .unwrap();

    let vendor = machine.system.profiles.join("vendor.profile");
    fs::write(
        &vendor,
        "/usr/bin/other {\n include if exists <local/vendor.profile>\n /extra r,\n}\n",
    )
    .unwrap();
    fs::write(
        machine.system.profiles.join("local/vendor.profile"),
        "include <abstractions/palladium/shared>\n",
    )
    .unwrap();
    machine.hook("#!/bin/sh\nif [ \"$1\" = verify ] && grep -q '^/usr/bin/other ' .input && grep -q /srv/conflict .input; then exit 1; fi\n");
    let before = machine.system.sets()[0].revision.clone();
    let failure = machine
        .save(set("/srv/conflict"), Some(before.clone()))
        .unwrap_err();
    assert!(failure.contains("vendor.profile"), "{failure}");
    assert_eq!(machine.system.sets()[0].revision, before);
    machine.save(set("/srv/compatible"), Some(before)).unwrap();
    assert!(machine.loaded().contains("/srv/compatible"));
}

#[test]
fn continues_recovery_after_one_file_cannot_be_restored() {
    let machine = Machine::new();
    let paths = [machine.program("first"), machine.program("second")];
    let files = paths
        .each_ref()
        .map(|path| App::new(path).unwrap().filename());
    let [first, second] = files
        .each_ref()
        .map(|file| machine.system.profiles.join("local").join(file));
    machine.hook(&format!(
        "#!/bin/sh\nif [ \"$1\" = load ]; then rm -- '{}'; mkdir -- '{}'; exit 1; fi\n",
        second.display(),
        second.display()
    ));
    let error = machine.add(&[&paths[0], &paths[1]], report()).unwrap_err();
    assert!(error.contains("Recovery incomplete"), "{error}");
    assert!(error.contains(&files[1]), "{error}");
    assert!(!first.exists());
    assert!(second.is_dir());
    assert!(
        files
            .iter()
            .all(|file| !machine.system.profiles.join(file).exists())
    );
}
