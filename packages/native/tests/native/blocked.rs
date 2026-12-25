//! What Palladium makes of the system log.

use std::fs;

use palladium_domain::app::App;
use palladium_native::blocked::{Blocked, Cause, LogProblem};
use serde_json::{Value, json};

use crate::machine::{FILENAME, Machine, write_script};

const NOTES: &str = "/usr/bin/notes";

/// A message as the kernel writes it.
fn denial(serial: u32, profile: &str, name: &str, mask: &str) -> String {
    format!(
        "audit: type=1400 audit(1797945133.{serial:03}:{serial}): apparmor=\"DENIED\" operation=\"open\" class=\"file\" profile=\"{profile}\" name=\"{name}\" pid=1 comm=\"notes\" requested_mask=\"{mask}\" denied_mask=\"{mask}\" fsuid=1000 ouid=1000"
    )
}

impl Machine {
    fn log(&self, entries: &[Value]) {
        let lines: String = entries.iter().map(|entry| format!("{entry}\n")).collect();
        fs::write(self.folder.path().join("log"), lines).unwrap();
        let log = self.folder.path().join("log");
        let script = format!("#!/bin/sh\ncat '{}'\n", log.display());
        write_script(&self.system.journal, &script);
    }

    fn deny(&self, messages: &[String]) -> Vec<Blocked> {
        let entries: Vec<Value> = messages
            .iter()
            .map(|message| json!({"MESSAGE": message}))
            .collect();
        self.log(&entries);
        self.system.blocked().blocked.unwrap()
    }
}

/// The titles of what a fix adds and removes.
fn fixes(item: &Blocked) -> Vec<(Vec<&str>, Vec<&str>)> {
    item.fixes
        .iter()
        .map(|fix| {
            (
                fix.add.iter().map(|line| &*line.review.title).collect(),
                fix.remove.iter().map(|line| &*line.review.title).collect(),
            )
        })
        .collect()
}

#[test]
fn tells_an_empty_log_from_one_it_may_not_read() {
    let machine = Machine::new();
    let missing = machine.system.blocked();
    assert_eq!(missing.blocked, None);
    assert_eq!(missing.log_problem, Some(LogProblem::JournalUnavailable));
    // Nonzero status takes precedence over any partial output the command left behind.
    write_script(&machine.system.journal, "#!/bin/sh\necho '{}'; exit 1\n");
    let failed = machine.system.blocked();
    assert_eq!(failed.blocked, None);
    assert_eq!(failed.log_problem, Some(LogProblem::JournalUnavailable));
    write_script(
        &machine.system.journal,
        "#!/bin/sh\necho 'Permission denied' >&2; exit 1\n",
    );
    assert_eq!(
        machine.system.blocked().log_problem,
        Some(LogProblem::JournalUnreadable)
    );
    machine.log(&[json!({"MESSAGE": "usb 1-1: new device"})]);
    let readable = machine.system.blocked();
    assert_eq!(readable.blocked, Some(Vec::new()));
    assert_eq!(readable.log_problem, None);
}

#[test]
fn points_to_the_audit_log_when_the_journal_has_no_apparmor_messages() {
    let machine = Machine::new();
    write_script(
        &machine.system.service_query,
        "#!/bin/sh\n[ \"$*\" = 'is-active --quiet auditd.service' ]\n",
    );
    machine.log(&[json!({"MESSAGE": "usb 1-1: new device"})]);
    let log = machine.system.blocked();
    assert_eq!(log.blocked, Some(Vec::new()));
    assert_eq!(log.log_problem, Some(LogProblem::AuditLogSeparate));
}

#[test]
fn asks_only_for_sources_a_program_cannot_forge() {
    let machine = Machine::new();
    let asked = machine.folder.path().join("asked");
    write_script(
        &machine.system.journal,
        &format!("#!/bin/sh\necho \"$*\" >> '{}'\n", asked.display()),
    );
    machine.system.blocked();
    let asked = fs::read_to_string(asked).unwrap();
    assert_eq!(asked.lines().count(), 2);
    for line in asked.lines() {
        assert!(line.contains("_TRANSPORT=kernel"), "{line}");
    }
    assert!(
        asked
            .lines()
            .next()
            .unwrap()
            .ends_with("_TRANSPORT=kernel + _TRANSPORT=audit")
    );
}

#[test]
fn groups_repeats_and_counts_an_event_once() {
    let machine = Machine::new();
    let photo = "/srv/photos/one";
    let kernel = |serial| json!({"MESSAGE": denial(serial, NOTES, photo, "r")});
    // The audit system hands the same event over in another form.
    let audit = json!({
        "MESSAGE": format!("AVC apparmor=\"DENIED\" operation=\"open\" profile=\"{NOTES}\" name=\"{photo}\" comm=\"notes\" requested_mask=\"r\" denied_mask=\"r\""),
        "_SOURCE_REALTIME_TIMESTAMP": "1797945133002000",
        "_AUDIT_ID": "2",
    });
    let binary = json!({"MESSAGE": [97, 112, 112]});
    machine.log(&[
        kernel(1),
        kernel(2),
        audit,
        binary,
        json!({"MESSAGE": denial(3, NOTES, photo, "w")}),
    ]);
    let items = machine.system.blocked().blocked.unwrap();
    let found: Vec<(&str, usize, u64)> = items
        .iter()
        .map(|item| (&*item.title, item.count, item.last))
        .collect();
    assert_eq!(
        found,
        [
            ("change /srv/photos/one", 1, 1_797_945_133_003),
            ("open /srv/photos/one", 2, 1_797_945_133_002),
        ]
    );
    assert_eq!(items[0].filename.as_deref(), Some(FILENAME));
}

#[test]
fn offers_the_smallest_change_and_forgets_what_is_solved() {
    let machine = Machine::new();
    let read = denial(1, NOTES, "/srv/photos/one", "r");
    let items = machine.deny(std::slice::from_ref(&read));
    assert_eq!(items[0].cause, Cause::Profile);
    assert_eq!(
        fixes(&items[0]),
        [
            (vec!["Allow reading /srv/photos/one (file)"], vec![]),
            (
                vec!["Allow reading /srv/photos (folder and direct files)"],
                vec![]
            ),
        ]
    );
    let rules = json!([items[0].fixes[0].add[0].rule]);
    machine.change(rules).unwrap();
    assert_eq!(machine.system.blocked().blocked, Some(Vec::new()));

    // Writing next takes the place of the rule for reading.
    let write = denial(2, NOTES, "/srv/photos/one", "w");
    let items = machine.deny(&[read, write]);
    assert_eq!(items.len(), 1);
    assert_eq!(
        fixes(&items[0])[0],
        (
            vec!["Allow reading and writing /srv/photos/one (file)"],
            vec!["Allow reading /srv/photos/one (file)"]
        )
    );
}

#[test]
fn widens_a_folder_rule_instead_of_clashing_with_it() {
    let machine = Machine::new();
    machine
        .change(json!([
            {"kind": "folder", "path": "/srv/photos", "access": "read"},
            {"kind": "file", "path": "/srv/photos/private", "access": "block"}
        ]))
        .unwrap();
    let items = machine.deny(&[denial(1, NOTES, "/srv/photos/one", "w")]);
    assert_eq!(
        fixes(&items[0]),
        [(
            vec!["Allow reading and writing /srv/photos (folder and all subfolders)"],
            vec!["Allow reading /srv/photos (folder and all subfolders)"]
        )]
    );
}

#[test]
fn points_at_the_rule_or_set_that_decided() {
    let machine = Machine::new();
    let program = machine.program("tool");
    machine
        .save(
            json!({"name": "Private Files", "rules": [
                {"kind": "folder", "path": "/srv/private", "access": "block"}
            ]}),
            None,
        )
        .unwrap();
    machine
        .add(
            &[&program],
            json!([
                {"kind": "set", "name": "Private Files"},
                {"kind": "folder", "path": "/srv/photos", "access": "readonly"}
            ]),
        )
        .unwrap();
    let items = machine.deny(&[
        denial(3, &program, "/srv/private/key", "r"),
        denial(2, &program, "/srv/photos/one", "w"),
        // An app that is allowed everything else was blocked by a rule that is gone.
        denial(1, &program, "/srv/other", "r"),
    ]);
    let [private, photo] = &items[..] else {
        panic!("{items:?}");
    };
    assert_eq!(
        private.cause,
        Cause::Set {
            name: "Private Files".to_owned(),
            filename: "private-files".to_owned()
        }
    );
    assert!(private.fixes.is_empty());
    assert_eq!(photo.cause, Cause::Rule);
    assert_eq!(
        fixes(photo),
        [(
            vec!["Allow reading and writing /srv/photos (folder and all subfolders)"],
            vec!["Read only /srv/photos (folder and all subfolders)"]
        )]
    );
    assert_eq!(photo.filename, Some(App::new(&program).unwrap().filename()));
}

#[test]
fn explains_profiles_it_cannot_change() {
    let machine = Machine::new();
    fs::write(
        machine.system.profiles.join("two"),
        "profile one /srv/one {\n}\nprofile other /srv/other {\n}\n",
    )
    .unwrap();
    for (profile, filename) in [
        ("other", Some("two")),
        ("/usr/bin/notes//hat", Some(FILENAME)),
        ("unknown", None),
    ] {
        let items = machine.deny(&[denial(1, profile, "/srv/x", "r")]);
        assert_eq!(items[0].filename.as_deref(), filename);
        assert!(items[0].fixes.is_empty());
        if profile == "other" {
            assert!(items[0].note.is_none());
        } else {
            assert!(items[0].note.unwrap().contains("cannot change"));
        }
    }
}

#[test]
fn activity_uses_the_declared_label_and_never_guesses_between_files() {
    let machine = Machine::new();
    let fixture = include_str!("../fixtures/claude.apparmor");
    fs::write(machine.system.profiles.join("sample"), fixture).unwrap();
    let events = [
        denial(1, "claude-versions", "/srv/x", "r"),
        denial(2, "/usr/bin/claude-desktop", "/srv/x", "r"),
    ];
    let items = machine.deny(&events);
    assert_eq!(items.len(), 2);
    for item in items {
        assert_eq!(item.filename.as_deref(), Some("sample"));
        assert!(item.note.is_none() && item.fixes.is_empty());
    }
    fs::write(machine.system.profiles.join("duplicate"), fixture).unwrap();
    assert!(
        machine
            .deny(&events)
            .iter()
            .all(|item| item.filename.is_none())
    );
}
