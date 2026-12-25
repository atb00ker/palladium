//! Turning the limits of an app on, only watched and off.

use std::fs;
use std::os::unix::fs::symlink;

use palladium_domain::app::App;
use palladium_native::change::{Change, Removal};
use palladium_native::mode::{Mode, Status, Switch};
use serde_json::json;

use crate::machine::{BASE, FILENAME, Machine, report, write_script};

impl Machine {
    fn switch(&self, filename: &str, mode: Mode, accept_high_impact: bool) -> Result<(), String> {
        let switch = Switch {
            filename: filename.to_owned(),
            revision: self
                .system
                .show(filename)
                .map(|profile| profile.revision)
                .unwrap_or_default(),
            mode,
            accept_high_impact,
        };
        self.system
            .check_switch(&switch)
            .map_err(|error| error.to_string())?;
        self.send(&Change::Switch(switch))
    }

    fn kernel(&self) -> String {
        fs::read_to_string(self.system.security.join("profiles")).unwrap()
    }

    fn has_marker(&self, folder: &str) -> bool {
        self.system
            .profiles
            .join(folder)
            .join(FILENAME)
            .is_symlink()
    }

    fn status(&self) -> Option<Status> {
        self.system.show(FILENAME).unwrap().status
    }

    /// The part of the kernel's list that needs no root.
    fn list_running(&self, mode: &str) {
        let folder = self.system.security.join("policy/profiles/notes.1");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("name"), "/usr/bin/notes\n").unwrap();
        fs::write(folder.join("mode"), format!("{mode}\n")).unwrap();
    }
}

#[test]
fn switches_between_on_watching_and_off() {
    let machine = Machine::new();
    machine.change(report()).unwrap();
    assert_eq!(machine.status(), Some(Status::On));

    machine.switch(FILENAME, Mode::Watch, true).unwrap();
    assert_eq!(machine.kernel(), "/usr/bin/notes (complain)\n");
    assert!(machine.has_marker("force-complain"));
    assert_eq!(machine.status(), Some(Status::Watching));
    // Rules can change while the app is only watched, and it stays watched.
    machine.change(json!([])).unwrap();
    machine.change(report()).unwrap();
    assert_eq!(machine.kernel(), "/usr/bin/notes (complain)\n");

    machine.switch(FILENAME, Mode::Off, true).unwrap();
    assert_eq!(machine.kernel(), "");
    assert_eq!(machine.status(), Some(Status::Off));
    // Then a change waits on disk.
    let loaded = machine.loaded();
    machine.change(json!([])).unwrap();
    machine.change(report()).unwrap();
    assert_eq!(
        (machine.loaded(), machine.kernel()),
        (loaded, String::new())
    );

    machine.switch(FILENAME, Mode::Enforce, false).unwrap();
    assert_eq!(machine.kernel(), "/usr/bin/notes (enforce)\n");
    assert!(!machine.has_marker("disable") && !machine.has_marker("force-complain"));
    assert!(machine.loaded().ends_with("\"/srv/report\" r,\n\n\n}\n"));
    let vendor = fs::read_to_string(machine.system.profiles.join(FILENAME)).unwrap();
    assert_eq!(vendor, BASE, "the vendor file never changes");
}

#[test]
fn needs_confirmation_to_take_limits_away() {
    let machine = Machine::new();
    for mode in [Mode::Watch, Mode::Off] {
        let refusal = machine.switch(FILENAME, mode, false).unwrap_err();
        assert!(refusal.contains("Confirm"));
    }
    assert_eq!(machine.kernel(), "/usr/bin/notes (enforce)\n");
    let stale = Switch {
        filename: FILENAME.to_owned(),
        revision: "old".to_owned(),
        mode: Mode::Enforce,
        accept_high_impact: false,
    };
    let refusal = machine.send(&Change::Switch(stale)).unwrap_err();
    assert!(refusal.contains("Another edit"));
}

#[test]
fn goes_back_when_a_switch_fails() {
    let machine = Machine::new();
    machine.switch(FILENAME, Mode::Watch, true).unwrap();
    // Loading fails for the enforcing profile only.
    machine.hook("#!/bin/sh\n[ $1 != load ] || grep -q '^# complain' .input\n");
    let refusal = machine.switch(FILENAME, Mode::Enforce, false).unwrap_err();
    assert!(refusal.contains("restored"));
    assert!(machine.has_marker("force-complain"));
    assert_eq!(machine.kernel(), "/usr/bin/notes (complain)\n");

    // From off, going back means unloading again.
    machine.hook("#!/bin/sh\n");
    machine.switch(FILENAME, Mode::Off, true).unwrap();
    machine.hook("#!/bin/sh\n[ $1 != load ]\n");
    let refusal = machine.switch(FILENAME, Mode::Enforce, false).unwrap_err();
    assert!(refusal.contains("restored"));
    assert!(machine.has_marker("disable"));
    assert_eq!(machine.kernel(), "");
}

#[test]
fn leaves_ambiguous_and_essential_profiles_alone() {
    let machine = Machine::new();
    let profiles = &machine.system.profiles;
    let write = |text: &str| fs::write(profiles.join(FILENAME), text).unwrap();
    write(&BASE.repeat(2));
    assert!(
        machine
            .switch(FILENAME, Mode::Watch, true)
            .unwrap_err()
            .contains("one top-level profile")
    );
    write(&BASE.replace("/usr/bin/notes", "/usr/sbin/sshd"));
    write_script(
        &machine.system.parsers[0],
        "#!/bin/sh\ncat > /dev/null\necho /usr/sbin/sshd\n",
    );
    assert!(
        machine
            .switch(FILENAME, Mode::Enforce, false)
            .unwrap_err()
            .contains("lock you out")
    );
    assert!(!machine.has_marker("disable") && !machine.has_marker("force-complain"));
}

#[test]
fn explains_a_file_that_says_to_only_watch() {
    let machine = Machine::new();
    let text = BASE.replace(" {", " flags=(complain) {");
    fs::write(machine.system.profiles.join(FILENAME), &text).unwrap();
    assert_eq!(machine.status(), Some(Status::Inactive));
    let refusal = machine.switch(FILENAME, Mode::Enforce, false).unwrap_err();
    assert!(refusal.contains("sudo aa-enforce"));
    // Its rules can be prepared before that.
    fs::write(
        machine.system.security.join("profiles"),
        "/usr/bin/notes (complain)\n",
    )
    .unwrap();
    machine.change(report()).unwrap();
    assert_eq!(
        fs::read_to_string(machine.system.profiles.join(FILENAME)).unwrap(),
        text
    );
}

#[test]
fn notices_limits_that_are_saved_but_not_active() {
    let machine = Machine::new();
    fs::create_dir_all(machine.system.security.join("policy/profiles")).unwrap();
    assert_eq!(machine.status(), Some(Status::Inactive));
    machine.list_running("complain");
    assert_eq!(machine.status(), Some(Status::Inactive));
    machine.list_running("enforce");
    assert_eq!(machine.status(), Some(Status::On));

    fs::write(machine.system.security.join("profiles"), "").unwrap();
    assert!(machine.change(report()).unwrap_err().contains("not active"));
    machine.switch(FILENAME, Mode::Enforce, false).unwrap();
    machine.change(report()).unwrap();
}

#[test]
fn keeps_what_an_administrator_put_in_place() {
    let machine = Machine::new();
    let folder = machine.system.profiles.join("disable");
    fs::create_dir(&folder).unwrap();
    let marker = folder.join(FILENAME);
    symlink("../usr.bin.notes", &marker).unwrap();
    machine.switch(FILENAME, Mode::Off, true).unwrap();
    assert_eq!(
        fs::read_link(&marker).unwrap().to_str(),
        Some("../usr.bin.notes")
    );
    fs::remove_file(&marker).unwrap();
    fs::write(&marker, "a note").unwrap();
    let refusal = machine.switch(FILENAME, Mode::Enforce, false).unwrap_err();
    assert!(refusal.contains("by hand"));
    assert_eq!(fs::read_to_string(&marker).unwrap(), "a note");
}

#[test]
fn removes_an_added_app_whose_limits_are_off() {
    let machine = Machine::new();
    let program = machine.program("tool");
    let set = |access: &str| {
        json!({"name": "Private", "rules": [
            {"kind": "file", "path": "/srv/report", "access": access}
        ]})
    };
    machine.save(set("block"), None).unwrap();
    machine
        .add(&[&program], json!([{"kind": "set", "name": "Private"}]))
        .unwrap();
    let filename = App::new(&program).unwrap().filename();
    machine.switch(&filename, Mode::Off, true).unwrap();
    // A rule set still changes, without loading the app that is off.
    let revision = machine.system.sets()[0].revision.clone();
    machine.save(set("read"), Some(revision)).unwrap();
    assert!(!machine.kernel().contains("tool"));

    machine
        .send(&Change::Remove(Removal {
            revision: machine.system.show(&filename).unwrap().revision,
            filename: filename.clone(),
        }))
        .unwrap();
    let marker = machine.system.profiles.join("disable").join(&filename);
    assert!(!marker.is_symlink());
    machine.add(&[&program], json!([])).unwrap();
    assert!(machine.kernel().contains("tool (enforce)"));
}
