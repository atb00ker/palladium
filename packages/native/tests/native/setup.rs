//! What Palladium finds out about the machine without changing it.

use std::fs;
use std::os::unix::fs::symlink;

use palladium_native::change::Change;
use palladium_native::mode::Status;
use palladium_native::setup::{Family, Step};
use serde_json::json;

use crate::machine::{Machine, write_script};

#[test]
fn goes_through_what_has_to_be_in_place() {
    let machine = Machine::new();
    let steps = || -> Vec<(Step, bool)> {
        let setup = machine.system.setup();
        setup
            .checks
            .iter()
            .map(|check| (check.step, check.is_done))
            .collect()
    };
    assert_eq!(
        steps(),
        [
            (Step::Kernel, false),
            (Step::Tools, true),
            (Step::Helper, false),
        ],
        "without systemd nobody knows about the service"
    );
    fs::write(&machine.system.enabled, "Y\n").unwrap();
    write_script(&machine.system.pkexec, "");
    machine.install_compatible_helper();
    for (answer, is_done) in [("disabled", false), ("masked", false), ("enabled", true)] {
        let script = format!(
            "#!/bin/sh\n[ \"$*\" = 'is-enabled apparmor.service' ] && echo {answer}\nexit 1\n"
        );
        write_script(&machine.system.service_query, &script);
        assert_eq!(
            steps(),
            [
                (Step::Kernel, true),
                (Step::Tools, true),
                (Step::Service, is_done),
                (Step::Helper, true),
            ]
        );
    }
}

#[test]
fn knows_the_distribution_and_its_security_module() {
    let machine = Machine::new();
    let modules = machine.system.security.with_file_name("lsm");
    for (release, family) in [
        ("ID=ubuntu\nID_LIKE=debian\n", Family::Debian),
        ("ID=debian\n", Family::Debian),
        (
            "ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n",
            Family::Suse,
        ),
        ("ID=manjaro\nID_LIKE=arch\n", Family::Arch),
        ("ID=fedora\n", Family::Other),
    ] {
        fs::write(&machine.system.release, release).unwrap();
        assert_eq!(machine.system.setup().family, family);
    }
    assert!(!machine.system.setup().has_selinux);
    fs::write(modules, "lockdown,capability,yama,selinux,bpf").unwrap();
    assert!(machine.system.setup().has_selinux);
}

#[test]
fn finds_apps_that_started_before_their_rules() {
    let machine = Machine::new();
    let (editor, player) = (machine.program("editor"), machine.program("player"));
    machine.add(&[&editor, &player], json!([])).unwrap();
    let start = |id: u32, program: &str, label: &str, namespace: &str| {
        let process = machine.system.processes.join(id.to_string());
        fs::create_dir_all(process.join("attr/apparmor")).unwrap();
        fs::create_dir_all(process.join("ns")).unwrap();
        fs::write(process.join("attr/apparmor/current"), label).unwrap();
        symlink(program, process.join("exe")).unwrap();
        symlink(namespace, process.join("ns/mnt")).unwrap();
    };
    let own = machine.system.processes.join("self/ns");
    fs::create_dir_all(&own).unwrap();
    symlink("mnt:[1]", own.join("mnt")).unwrap();
    start(1, &player, &format!("{player} (enforce)\n"), "mnt:[1]");
    start(2, &player, "unconfined\n", "mnt:[2]");
    assert_eq!(machine.system.activity().restart, Vec::<String>::new());
    start(3, &editor, "unconfined\n", "mnt:[1]");
    let [filename] = &machine.system.activity().restart[..] else {
        panic!("one app");
    };
    assert!(filename.starts_with("palladium.editor."));
}

#[test]
fn rejects_an_incompatible_helper_before_starting_polkit() {
    let machine = Machine::new();
    fs::write(&machine.system.enabled, "Y\n").unwrap();
    let marker = machine.folder.path().join("authorized");
    write_script(
        &machine.system.pkexec,
        &format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    );
    let request = Change::Edit(machine.request(json!([])));
    for script in [
        "#!/bin/sh\nprintf 'palladium-99\\n'\n",
        "#!/bin/sh\nexit 1\n",
    ] {
        write_script(&machine.system.helper, script);
        let setup = machine.system.setup();
        assert_eq!(
            setup.helper_problem.as_deref(),
            Some(palladium_native::MATCH_HELPER)
        );
        assert!(
            setup
                .checks
                .iter()
                .any(|check| check.step == Step::Helper && !check.is_done)
        );
        assert_eq!(machine.system.discover().problem, setup.helper_problem);
        assert!(
            machine
                .system
                .authorize(&request)
                .unwrap_err()
                .to_string()
                .contains("incompatible")
        );
        assert!(!marker.exists());
    }
    machine.install_compatible_helper();
    assert_eq!(machine.system.setup().helper_problem, None);
    machine.system.authorize(&request).unwrap();
    assert!(marker.is_file());
}

#[test]
fn does_not_confirm_duplicate_profile_definitions() {
    let machine = Machine::new();
    let duplicate = "vendor.profile";
    fs::write(
        machine.system.profiles.join(duplicate),
        "profile unrelated {\n}\nprofile /usr/bin/notes flags=(unconfined) {\n}\n",
    )
    .unwrap();
    let discovery = machine.system.discover();
    assert_eq!(discovery.profiles.len(), 2);
    for profile in discovery.profiles {
        assert_eq!(
            profile.status,
            Some(palladium_native::mode::Status::Unknown)
        );
        let problem = profile.problem.unwrap();
        assert!(problem.contains("same profile"));
        assert!(problem.contains(duplicate));
        assert!(problem.contains(crate::machine::FILENAME));
    }
    let failure = machine
        .system
        .check(&machine.request(json!([])))
        .unwrap_err();
    assert!(failure.to_string().contains("same profile"));
    fs::rename(
        machine.system.profiles.join(duplicate),
        machine.system.profiles.join("vendor.profile.dpkg-new"),
    )
    .unwrap();
    assert!(machine.system.check(&machine.request(json!([]))).is_ok());
}

#[test]
fn distinguishes_unavailable_status_and_keeps_other_loaded_entries() {
    use palladium_native::mode::Status;

    let machine = Machine::new();
    let filename = crate::machine::FILENAME;
    fs::remove_file(machine.system.security.join("profiles")).unwrap();
    assert_eq!(
        machine.system.show(filename).unwrap().status,
        Some(Status::Unknown)
    );

    let tree = machine.system.security.join("policy/profiles");
    let running = tree.join("notes.1");
    let gone = tree.join("unrelated.2");
    fs::create_dir_all(&running).unwrap();
    fs::create_dir_all(&gone).unwrap();
    fs::write(running.join("name"), "/usr/bin/notes\n").unwrap();
    fs::write(running.join("mode"), "enforce\n").unwrap();
    assert_eq!(
        machine.system.show(filename).unwrap().status,
        Some(Status::On)
    );

    fs::create_dir(gone.join("mode")).unwrap();
    fs::write(gone.join("name"), "unrelated\n").unwrap();
    assert_eq!(
        machine.system.show(filename).unwrap().status,
        Some(Status::On)
    );
    fs::remove_dir_all(&running).unwrap();
    assert_eq!(
        machine.system.show(filename).unwrap().status,
        Some(Status::Unknown)
    );
}

#[test]
fn describes_each_label_in_a_hand_written_policy_file() {
    let machine = Machine::new();
    let file = machine.system.profiles.join("claude");
    let policy = include_str!("../fixtures/claude.apparmor");
    fs::write(&file, policy).unwrap();
    fs::write(
        machine.system.security.join("profiles"),
        "/usr/bin/claude-desktop (enforce)\nclaude-versions (complain)\n",
    )
    .unwrap();

    let entries = machine.system.discover().profiles;
    let profile = entries
        .iter()
        .find(|profile| profile.filename == "claude")
        .unwrap();
    assert_eq!(profile.declarations.len(), 4);
    assert_eq!(profile.sources, policy);
    assert!(profile.problem.is_some());
    assert_eq!(profile.declarations[0].status, Status::On);
    assert_eq!(profile.declarations[1].status, Status::Inactive);
    let versions = &profile.declarations[3];
    assert_eq!(versions.status, Status::Watching);
    assert_eq!(versions.label, "claude-versions");
    assert_eq!(
        versions.attachments,
        ["/home/example/.local/share/claude/versions/*"]
    );
    for declaration in &profile.declarations {
        assert_eq!(
            declaration
                .text
                .matches("#include <abstractions/cursor>")
                .count(),
            1
        );
    }
    assert_eq!(fs::read_to_string(file).unwrap(), policy);
}

#[test]
fn shared_source_finds_four_declarations_through_a_nested_include() {
    let machine = Machine::new();
    let policy = include_str!("../fixtures/claude.apparmor");
    fs::write(machine.system.profiles.join("claude"), policy).unwrap();
    let abstractions = machine.system.profiles.join("abstractions");
    fs::create_dir_all(&abstractions).unwrap();
    fs::write(
        abstractions.join("cursor"),
        "include <abstractions/project-files>\n",
    )
    .unwrap();
    fs::write(
        abstractions.join("project-files"),
        "/home/example/projects/** r,\n",
    )
    .unwrap();

    let cursor = machine.system.abstraction_source("cursor").unwrap();
    assert_eq!(cursor.includes, ["project-files"]);
    let nested = machine.system.abstraction_source("project-files").unwrap();
    assert_eq!(nested.users.len(), 4);
    assert!(
        nested
            .users
            .iter()
            .any(|entry| entry.label == "claude-versions")
    );
    assert!(machine.system.abstraction_source("../claude").is_err());
}
