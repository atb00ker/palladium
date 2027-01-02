use std::fs;

use palladium_domain::fragment::{CapabilityChange, PathChange, Permission, StatementChange};
use palladium_domain::rule::Access;
use palladium_native::change::Change;
use palladium_native::fragment::{FragmentEdit, SourceDraft, Target};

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
        statements: vec![],
        capabilities: vec![],
        accept_high_impact: false,
    }
}

#[test]
fn pivot_root_replacement_requires_confirmation_and_kernel_mediation() {
    let machine = machine();
    notes_uses_cursor(&machine);
    let system = &machine.system;
    fs::write(
        system.profiles.join("abstractions/cursor"),
        format!("{SHARED}  pivot_root, # keep\n"),
    )
    .unwrap();
    let mut edit = draft(&machine, shared());
    edit.statements.push(StatementChange {
        index: 0,
        access: Some(Access::Block),
    });
    let error = machine.send(&Change::Fragment(edit.clone())).unwrap_err();
    assert!(error.contains("Confirm the permission changes"), "{error}");
    let error = system.preview_fragment(&edit).err().unwrap().to_string();
    assert!(
        error.contains("does not enforce changes to the root filesystem"),
        "{error}"
    );

    let mount = system.security.join("features/mount");
    fs::create_dir(&mount).unwrap();
    fs::write(mount.join("mask"), "mount umount pivot_root").unwrap();
    let preview = system.preview_fragment(&edit).unwrap();
    assert_eq!(preview.confirmations, 1);
    let preview = serde_json::to_value(preview).unwrap();
    assert_eq!(preview["users"][0]["label"], "/usr/bin/notes");
    assert_eq!(
        preview["files"][0]["after"],
        format!("{SHARED}  audit deny pivot_root, # keep\n"),
    );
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
fn shared_rows_report_original_source_in_rule_and_path_order() {
    let machine = machine();
    let system = &machine.system;
    fs::write(
        system.profiles.join("abstractions/cursor"),
        b"  /tmp/read r, # literal file\r\n\tdeny /tmp/write/** rw, # path only\r\n  network inet6 stream, # literal socket\n",
    )
    .unwrap();
    let fragment = system.fragment(&shared()).unwrap();
    let sources = fragment.sources.unwrap();
    assert_eq!(
        sources.rules,
        [
            "  /tmp/read r, # literal file\r\n",
            "  network inet6 stream, # literal socket\n"
        ]
    );
    assert_eq!(sources.paths, ["\tdeny /tmp/write/** rw, # path only\r\n"]);
    assert_eq!(sources.rules.len(), fragment.rules.len());
    assert_eq!(sources.paths.len(), fragment.paths.len());
    assert!(
        system
            .fragment(&private("claude-versions"))
            .unwrap()
            .sources
            .is_none()
    );
}

fn notes_uses_cursor(machine: &Machine) {
    let system = &machine.system;
    fs::remove_file(system.profiles.join("claude")).unwrap();
    fs::write(
        system.profiles.join("usr.bin.notes"),
        crate::machine::BASE.replace("  #include", "  #include <abstractions/cursor>\n  #include"),
    )
    .unwrap();
    let parser = crate::machine::PARSER
        .replace("-N) step=names", "-p) step=preprocess ;; -N) step=names")
        .replace(
            "cat > .input",
            r#"previous=
for arg in "$@"; do
  [ "$previous" != -b ] || base="$arg"
  previous="$arg"
done
cat > .input"#,
        )
        .replace(
            "  compile)",
            r#"  preprocess)
    cat .input
    if grep -Fq '<abstractions/cursor>' .input; then cat "$base/abstractions/cursor"; fi ;;
  compile)"#,
        );
    write_script(&system.parsers[0], &parser);
}

#[test]
fn shared_capability_changes_require_confirmation_to_lift_a_denial() {
    let machine = machine();
    let system = &machine.system;
    let fragment = system.profiles.join("abstractions/cursor");
    let mut other = draft(&machine, private("claude-versions"));
    other.capabilities = vec![CapabilityChange {
        index: 0,
        access: None,
    }];
    assert!(system.preview_fragment(&other).is_err());
    notes_uses_cursor(&machine);
    let original = "  audit deny capability chown, # preserve\n";
    fs::write(&fragment, original).unwrap();
    let caps = system.security.join("features/caps");
    fs::create_dir(&caps).unwrap();
    fs::write(caps.join("mask"), "chown\n").unwrap();

    let mut edit = draft(&machine, shared());
    for access in [None, Some(Access::Allow)] {
        edit.capabilities = vec![CapabilityChange { index: 0, access }];
        let preview = serde_json::to_value(system.preview_fragment(&edit).unwrap()).unwrap();
        assert_eq!(preview["confirmations"], 1);
        assert_eq!(preview["users"][0]["label"], "/usr/bin/notes");
        assert_eq!(preview["users"].as_array().unwrap().len(), 1);
        assert!(
            machine
                .send(&Change::Fragment(edit.clone()))
                .unwrap_err()
                .contains("Confirm")
        );
        assert_eq!(fs::read_to_string(&fragment).unwrap(), original);
    }
    edit.capabilities[0].index = 1;
    assert!(system.preview_fragment(&edit).is_err());

    edit.capabilities[0].index = 0;
    fs::write(&fragment, "  capability chown, # changed\n").unwrap();
    assert!(system.preview_fragment(&edit).is_err());
    let mut current = draft(&machine, shared());
    current.capabilities = vec![CapabilityChange {
        index: 0,
        access: Some(Access::Block),
    }];
    let preview = serde_json::to_value(system.preview_fragment(&current).unwrap()).unwrap();
    assert_eq!(preview["confirmations"], 0);
    assert_eq!(
        preview["files"][0]["after"],
        "  audit deny capability chown, # changed\n"
    );
    machine.send(&Change::Fragment(current)).unwrap();
    assert_eq!(
        fs::read_to_string(&fragment).unwrap(),
        "  audit deny capability chown, # changed\n"
    );
}

#[test]
fn profile_body_capability_changes_compose_with_private_rules() {
    let machine = machine();
    let system = &machine.system;
    let parser = crate::machine::PARSER
        .replace("-N) step=names", "-p) step=preprocess ;; -N) step=names")
        .replace("  compile)", "  preprocess) cat .input ;;\n  compile)");
    write_script(&system.parsers[0], &parser);
    let profile = system.profiles.join("usr.bin.notes");
    let original = "/usr/bin/notes {\n  audit deny capability chown, # keep\n}\n";
    fs::write(&profile, original).unwrap();
    let caps = system.security.join("features/caps");
    fs::create_dir(&caps).unwrap();
    fs::write(caps.join("mask"), "chown\n").unwrap();
    let target = Target::Profile {
        filename: "usr.bin.notes".into(),
        label: "/usr/bin/notes".into(),
    };
    let slot_source = system.fragment(&target).unwrap().sources.unwrap();
    assert_eq!(
        slot_source.capabilities,
        ["  audit deny capability chown, # keep\n"]
    );
    assert!(slot_source.rules.is_empty() && slot_source.paths.is_empty());

    let mut edit = draft(&machine, target.clone());
    edit.capabilities = vec![CapabilityChange {
        index: 0,
        access: Some(Access::Allow),
    }];
    let preview = serde_json::to_value(system.preview_fragment(&edit).unwrap()).unwrap();
    assert_eq!(preview["confirmations"], 1);
    assert_eq!(preview["files"].as_array().unwrap().len(), 1);
    assert_eq!(
        preview["files"][0]["after"],
        "/usr/bin/notes {\n  capability chown, # keep\n}\n"
    );
    assert!(
        machine
            .send(&Change::Fragment(edit.clone()))
            .unwrap_err()
            .contains("Confirm")
    );
    assert_eq!(fs::read_to_string(&profile).unwrap(), original);
    edit.accept_high_impact = true;
    machine.send(&Change::Fragment(edit)).unwrap();
    assert_eq!(
        fs::read_to_string(&profile).unwrap(),
        "/usr/bin/notes {\n  capability chown, # keep\n}\n"
    );
    assert_eq!(
        fs::read_dir(system.profiles.join("local")).unwrap().count(),
        0
    );

    let mut mixed = draft(&machine, target.clone());
    mixed.capabilities = vec![CapabilityChange {
        index: 0,
        access: Some(Access::Block),
    }];
    mixed.rules = machine
        .request(serde_json::json!([
            {"kind": "file", "path": "/tmp/read", "access": "read"}
        ]))
        .rules;
    let preview = serde_json::to_value(system.preview_fragment(&mixed).unwrap()).unwrap();
    assert_eq!(preview["confirmations"], 0);
    assert_eq!(preview["files"].as_array().unwrap().len(), 2);
    machine.send(&Change::Fragment(mixed)).unwrap();
    let body = fs::read_to_string(&profile).unwrap();
    assert!(
        body.contains(
            "audit deny capability chown, # keep\n    #include if exists <local/palladium-"
        )
    );
    let local = fs::read_dir(system.profiles.join("local"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let local_bytes = fs::read(&local).unwrap();

    let source = system.fragment_source(&target).unwrap();
    assert!(!source.text.contains("#include if exists"));
    let addition = "  deny /srv/private/** r,";
    let mut review = system
        .preview_fragment_source(&SourceDraft {
            target: target.clone(),
            revision: source.revision,
            text: source.text + addition,
        })
        .unwrap();
    review.edit.confirmed = true;
    machine.send(&Change::Source(review.edit)).unwrap();
    let expanded = fs::read_to_string(&profile).unwrap();
    assert_eq!(
        expanded,
        body.replace("    #include", &format!("{addition}\n    #include"))
    );
    assert_eq!(fs::read(&local).unwrap(), local_bytes);

    let mut remove = draft(&machine, target);
    remove.capabilities = vec![CapabilityChange {
        index: 0,
        access: None,
    }];
    remove.accept_high_impact = true;
    machine.send(&Change::Fragment(remove)).unwrap();
    assert_eq!(
        fs::read_to_string(&profile).unwrap(),
        expanded.replace("audit deny capability chown,", "")
    );
    assert_eq!(fs::read(local).unwrap(), local_bytes);
}

#[test]
fn source_review_only_commits_the_confirmed_typed_changes() {
    let machine = machine();
    let system = &machine.system;
    let parser = crate::machine::PARSER
        .replace("-N) step=names", "-p) step=preprocess ;; -N) step=names")
        .replace("  compile)", "  preprocess) cat .input ;;\n  compile)");
    write_script(&system.parsers[0], &parser);
    let profile = system.profiles.join("usr.bin.notes");
    let original = "/usr/bin/notes {\n  audit deny capability chown, # keep\n}\n";
    fs::write(&profile, original).unwrap();
    let caps = system.security.join("features/caps");
    fs::create_dir(&caps).unwrap();
    fs::write(caps.join("mask"), "chown net_raw\n").unwrap();
    let target = Target::Profile {
        filename: "usr.bin.notes".into(),
        label: "/usr/bin/notes".into(),
    };
    let source = system.fragment_source(&target).unwrap();
    assert_eq!(source.text, "  audit deny capability chown, # keep\n");
    let replacement =
        "  capability chown, # keep\n  deny /srv/private/** r,\n  audit deny capability net_raw,";
    let revised = format!("/usr/bin/notes {{\n{replacement}\n}}\n");
    let mut draft = SourceDraft {
        target,
        revision: source.revision,
        text: replacement.into(),
    };
    let result = system.preview_fragment_source(&draft).unwrap();
    let preview = serde_json::to_value(result.preview).unwrap();
    assert_eq!(preview["confirmations"], 1);
    assert_eq!(preview["files"][0]["before"], original);
    assert_eq!(preview["files"][0]["after"], revised);
    assert_eq!(preview["users"][0]["label"], "/usr/bin/notes");
    let mut edit = result.edit;
    let payload = serde_json::to_value(&edit).unwrap();
    assert!(payload.get("text").is_none());
    assert_eq!(payload["appended_paths"], edit.appended_rules);
    let mut unsupported = draft.clone();
    unsupported
        .text
        .push_str("\n  audit deny capability mknod,");
    assert!(system.preview_fragment_source(&unsupported).is_err());
    assert!(
        machine
            .send(&Change::Source(edit.clone()))
            .unwrap_err()
            .contains("confirm")
    );
    edit.confirmed = true;
    let mut changed = edit.clone();
    changed.appended_rules = "  deny /srv/different/** r,\n".into();
    assert!(
        machine
            .send(&Change::Source(changed))
            .unwrap_err()
            .contains("review has changed")
    );
    draft.text.push_str("  #include </outside/policy>\n");
    assert!(system.preview_fragment_source(&draft).is_err());
    assert_eq!(fs::read_to_string(&profile).unwrap(), original);
    machine.send(&Change::Source(edit.clone())).unwrap();
    assert_eq!(fs::read_to_string(&profile).unwrap(), revised);
    let fragment = system.fragment(&draft.target).unwrap();
    assert_eq!(fragment.capabilities.len(), 2);
    assert_eq!(fragment.capabilities[1].access, Access::Block);
    assert!(
        machine
            .send(&Change::Source(edit))
            .unwrap_err()
            .contains("changed")
    );
    assert_eq!(
        fs::read_dir(system.profiles.join("local")).unwrap().count(),
        0
    );
}

#[test]
fn shared_statement_source_changes_apply_through_the_same_kernel_gate() {
    let machine = machine();
    notes_uses_cursor(&machine);
    let system = &machine.system;
    let fragment = system.profiles.join("abstractions/cursor");
    let original = "  pivot_root, # keep\n";
    let changed = "  audit deny pivot_root, # keep\n";
    fs::write(&fragment, original).unwrap();
    let target = shared();
    let source = system.fragment_source(&target).unwrap();
    let draft = SourceDraft {
        target,
        revision: source.revision,
        text: changed.into(),
    };
    assert!(
        system
            .preview_fragment_source(&draft)
            .err()
            .unwrap()
            .to_string()
            .contains("does not enforce changes to the root filesystem")
    );

    let mut appended = draft.clone();
    appended.text = original.to_owned() + "  audit deny pivot_root,\n";
    assert!(
        system
            .preview_fragment_source(&appended)
            .err()
            .unwrap()
            .to_string()
            .contains("does not enforce changes to the root filesystem")
    );

    let mount = system.security.join("features/mount");
    fs::create_dir(&mount).unwrap();
    fs::write(mount.join("mask"), "mount umount pivot_root").unwrap();
    let addition = system.preview_fragment_source(&appended).unwrap();
    assert!(addition.edit.statements.is_empty());
    assert_eq!(addition.edit.appended_rules, "  audit deny pivot_root,\n");
    let mut reviewed = system.preview_fragment_source(&draft).unwrap().edit;
    let [statement] = reviewed.statements.as_slice() else {
        panic!("expected one reviewed statement");
    };
    assert_eq!(
        (statement.index, statement.access),
        (0, Some(Access::Block))
    );
    assert!(
        machine
            .send(&Change::Source(reviewed.clone()))
            .unwrap_err()
            .contains("confirm")
    );
    assert_eq!(fs::read_to_string(&fragment).unwrap(), original);
    reviewed.confirmed = true;
    machine.send(&Change::Source(reviewed)).unwrap();
    assert_eq!(fs::read_to_string(&fragment).unwrap(), changed);
}

#[test]
fn graphical_and_source_path_edits_preserve_sibling_profiles() {
    let machine = machine();
    let system = &machine.system;
    let parser = crate::machine::PARSER
        .replace("-N) step=names", "-p) step=preprocess ;; -N) step=names")
        .replace("  compile)", "  preprocess) cat .input ;;\n  compile)")
        .replace(
            r#"then added; else echo /usr/bin/notes; fi ;;"#,
            r#"then added; else sed -n 's!^\(/[^ ]*\) {.*!\1!p' .input; fi ;;"#,
        );
    write_script(&system.parsers[0], &parser);
    let file = system.profiles.join("usr.bin.notes");
    let line = "    deny owner /srv/example/** rw, # keep";
    let original = format!(
        "/usr/bin/notes {{\n{line}\n}}\n\n/usr/bin/sibling {{\n    capability chown,\n}}\n"
    );
    let revised = original.replacen(line, "    allow owner /srv/example/** r, # keep", 1);
    fs::write(&file, &original).unwrap();
    let target = Target::Profile {
        filename: "usr.bin.notes".into(),
        label: "/usr/bin/notes".into(),
    };
    let fragment = system.fragment(&target).unwrap();
    assert_eq!(fragment.paths.len(), 1);
    assert_eq!(fragment.sources.unwrap().paths, [format!("{line}\n")]);
    let sibling = Target::Profile {
        filename: "usr.bin.notes".into(),
        label: "/usr/bin/sibling".into(),
    };
    assert!(system.fragment(&sibling).unwrap().paths.is_empty());

    let mut graphical = draft(&machine, target.clone());
    graphical.paths.push(PathChange {
        index: 0,
        access: Some(Permission::Read),
    });
    let preview = serde_json::to_value(system.preview_fragment(&graphical).unwrap()).unwrap();
    assert_eq!(preview["confirmations"], 1);
    assert_eq!(preview["files"].as_array().unwrap().len(), 1);
    assert_eq!(preview["files"][0]["after"], revised);
    assert_eq!(preview["users"].as_array().unwrap().len(), 1);
    assert_eq!(preview["users"][0]["label"], "/usr/bin/notes");
    assert!(
        machine
            .send(&Change::Fragment(graphical))
            .unwrap_err()
            .contains("Confirm the permission changes first")
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    let source = system.fragment_source(&target).unwrap();
    let mut review = system
        .preview_fragment_source(&SourceDraft {
            target,
            revision: source.revision,
            text: source
                .text
                .replace(line, "    allow owner /srv/example/** r, # keep"),
        })
        .unwrap();
    assert_eq!(
        serde_json::to_value(&review.preview).unwrap()["files"],
        preview["files"]
    );
    assert!(
        machine
            .send(&Change::Source(review.edit.clone()))
            .unwrap_err()
            .contains("confirm")
    );
    review.edit.confirmed = true;
    machine.send(&Change::Source(review.edit.clone())).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), revised);
    assert_eq!(
        fs::read_dir(system.profiles.join("local")).unwrap().count(),
        0
    );
    assert!(
        machine
            .send(&Change::Source(review.edit))
            .unwrap_err()
            .contains("changed")
    );
}

#[test]
fn shared_source_path_changes_apply_only_the_reviewed_permission() {
    let machine = machine();
    notes_uses_cursor(&machine);
    let system = &machine.system;
    let fragment = system.profiles.join("abstractions/cursor");
    let original = "  deny owner /srv/example/** rw, # keep\n";
    let next = "  allow owner /srv/example/** r, # keep\n";
    fs::write(&fragment, original).unwrap();
    let target = shared();
    let source = system.fragment_source(&target).unwrap();
    assert_eq!(source.text, original);
    let mut draft = SourceDraft {
        target,
        revision: source.revision,
        text: next.into(),
    };
    let review = system.preview_fragment_source(&draft).unwrap();
    let preview = serde_json::to_value(review.preview).unwrap();
    assert_eq!(preview["files"][0]["before"], original);
    assert_eq!(preview["files"][0]["after"], next);
    assert_eq!(preview["users"][0]["label"], "/usr/bin/notes");
    let mut edit = review.edit;
    assert_eq!(edit.paths.len(), 1);
    assert!(edit.capabilities.is_empty());
    assert!(serde_json::to_value(&edit).unwrap().get("text").is_none());
    assert!(
        machine
            .send(&Change::Source(edit.clone()))
            .unwrap_err()
            .contains("confirm")
    );
    edit.confirmed = true;
    let mut tampered = edit.clone();
    tampered.paths[0].access = Some(Permission::DenyBoth);
    assert!(
        machine
            .send(&Change::Source(tampered))
            .unwrap_err()
            .contains("current path permissions")
    );
    let mut tampered = edit.clone();
    tampered.paths[0].access = None;
    assert!(
        machine
            .send(&Change::Source(tampered))
            .unwrap_err()
            .contains("review has changed")
    );
    draft.text = next.replace("/srv/example/**", "/srv/other/**");
    assert!(system.preview_fragment_source(&draft).is_err());
    assert_eq!(fs::read_to_string(&fragment).unwrap(), original);
    machine.send(&Change::Source(edit.clone())).unwrap();
    assert_eq!(fs::read_to_string(&fragment).unwrap(), next);
    assert!(
        machine
            .send(&Change::Source(edit))
            .unwrap_err()
            .contains("changed")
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

#[test]
fn distribution_include_directories_are_discovered_and_revision_checked() {
    let machine = machine();
    let system = &machine.system;
    let shares = system.profiles.join("samba");
    fs::create_dir(&shares).unwrap();
    fs::write(
        system.profiles.join("usr.sbin.smbd"),
        format!(
            "/usr/sbin/smbd {{\n  #include if exists {}/smbd-shares\n}}\n",
            shares.display()
        ),
    )
    .unwrap();
    let optional = draft(&machine, shared());
    fs::write(
        shares.join("smbd-shares"),
        "  include \"abstractions/cursor\"\n",
    )
    .unwrap();
    assert_ne!(draft(&machine, shared()).revision, optional.revision);
    let source = system.abstraction_source("cursor").unwrap();
    assert_eq!(source.users.len(), 5);
    assert!(
        source
            .users
            .iter()
            .any(|user| user.filename == "usr.sbin.smbd")
    );

    let edit = draft(&machine, shared());
    fs::write(shares.join("smbd-shares"), "# Changed on disk\n").unwrap();
    assert!(
        system
            .preview_fragment(&edit)
            .err()
            .unwrap()
            .to_string()
            .contains("changed")
    );
}

#[test]
fn outside_include_allows_inspection_but_blocks_policy_review() {
    let machine = machine();
    let system = &machine.system;
    fs::write(
        system.profiles.join("usr.sbin.smbd"),
        "/usr/sbin/smbd {\n  include if exists \"/outside/shares\"\n}\n",
    )
    .unwrap();
    let mut edit = draft(&machine, shared());
    edit.paths.push(PathChange {
        index: 1,
        access: Some(Permission::Read),
    });
    let message = system.preview_fragment(&edit).err().unwrap().to_string();
    assert!(message.contains("usr.sbin.smbd"));
    assert!(message.contains("include"));
    assert_eq!(
        fs::read_to_string(system.profiles.join("abstractions/cursor")).unwrap(),
        SHARED
    );
}
