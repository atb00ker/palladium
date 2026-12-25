//! What Palladium finds out about the machine without changing it.

use std::fs;
use std::os::unix::fs::symlink;

use palladium_native::change::Change;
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
