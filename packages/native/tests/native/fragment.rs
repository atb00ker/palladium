use std::fs;

use palladium_domain::fragment::{PathChange, Permission};
use palladium_native::change::Change;
use palladium_native::fragment::{FragmentEdit, Target};

use crate::machine::{Machine, write_script};

const ORIGINAL: &str = include_str!("../fixtures/claude.apparmor");
const SHARED: &str = "include if exists <abstractions/base>\n  deny /home/example/Documents/** rw,\n  allow /opt/example/tool* mix, # keep\n  capability,\n";

fn machine() -> Machine {
    let machine = Machine::new();
    let system = &machine.system;
    write_script(
        &system.package_query,
        "#!/bin/sh\nprintf 'dpkg-query: no path found matching pattern %s\\n' \"$3\" >&2\nexit 1\n",
    );
    fs::write(system.profiles.join("claude"), ORIGINAL).unwrap();
    fs::write(system.profiles.join("abstractions/cursor"), SHARED).unwrap();
    machine
}

fn shared() -> Target {
    Target::Shared {
        name: "cursor".into(),
    }
}

fn private(label: &str) -> Target {
    Target::Profile {
        filename: "claude".into(),
        label: label.into(),
    }
}

fn draft(machine: &Machine, target: Target) -> FragmentEdit {
    let fragment = machine.system.fragment(&target).unwrap();
    FragmentEdit {
        target,
        revision: fragment.revision,
        rules: fragment.rules,
        paths: vec![],
        accept_high_impact: false,
    }
}

#[test]
fn each_target_and_every_dependency_have_a_distinct_revision() {
    let machine = machine();
    let system = &machine.system;
    let first = draft(&machine, private("claude-versions"));
    let second = draft(&machine, private("/usr/bin/claude-desktop"));
    assert_ne!(first.revision, second.revision);
    let mut edit = draft(&machine, shared());
    assert_ne!(first.revision, edit.revision);
    assert_eq!(system.fragment(&shared()).unwrap().paths.len(), 2);
    assert_eq!(system.abstraction_source("cursor").unwrap().users.len(), 4);
    edit.paths.push(PathChange {
        index: 0,
        access: None,
    });
    assert!(
        machine
            .send(&Change::Fragment(edit.clone()))
            .unwrap_err()
            .contains("Confirm")
    );
    let summary = system
        .authorization_summary(&Change::Fragment(edit.clone()))
        .unwrap();
    edit.paths[0].access = Some(Permission::Read);
    let payload = serde_json::to_vec(&Change::Fragment(edit.clone())).unwrap();
    assert!(
        system
            .apply_request(&payload, &summary)
            .unwrap_err()
            .to_string()
            .contains("summary")
    );
    fs::write(
        system.profiles.join("abstractions/base"),
        "/usr/lib/example r,\n",
    )
    .unwrap();
    for proposal in [first, second, edit] {
        assert!(
            system
                .preview_fragment(&proposal)
                .err()
                .unwrap()
                .to_string()
                .contains("changed")
        );
    }
    assert_eq!(
        fs::read_to_string(system.profiles.join("claude")).unwrap(),
        ORIGINAL
    );
    assert_eq!(
        fs::read_to_string(system.profiles.join("abstractions/cursor")).unwrap(),
        SHARED
    );
}

#[test]
fn ambiguous_or_package_owned_targets_are_not_editable() {
    let machine = machine();
    let system = &machine.system;
    let target = private("claude-versions");
    assert!(system.fragment(&private("not-a-label")).is_err());
    assert!(
        system
            .fragment(&Target::Shared {
                name: "../claude".into()
            })
            .is_err()
    );
    fs::write(system.profiles.join("duplicate"), ORIGINAL).unwrap();
    assert!(system.fragment(&target).is_err());
    write_script(&system.package_query, "#!/bin/sh\nexit 0\n");
    for target in [target, shared()] {
        assert!(
            system
                .fragment(&target)
                .err()
                .unwrap()
                .to_string()
                .contains("package owns")
        );
    }
    write_script(&system.package_query, "#!/bin/sh\nexit 1\n");
    assert!(system.fragment(&shared()).is_err());
}
