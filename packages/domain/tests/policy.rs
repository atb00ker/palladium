use palladium_domain::explain::explain;
use palladium_domain::policy::{Policy, Source, check_filename};
use palladium_domain::rule::Rule;
use serde_json::json;

const BASE: &str = "/usr/bin/notes {\n  #include if exists <local/usr.bin.notes>\n}\n";

fn source(text: &str) -> Result<Source, String> {
    Source::parse("usr.bin.notes", text.into()).map_err(|refusal| refusal.to_string())
}

fn policy(local: Option<&[u8]>) -> Result<Policy, String> {
    Policy::parse(source(BASE)?, local.map(<[u8]>::to_vec)).map_err(|refusal| refusal.to_string())
}

fn rule() -> Vec<Rule> {
    serde_json::from_value(json!([{"kind": "file", "path": "/srv/reports", "access": "read"}]))
        .expect("the rule is well formed")
}

#[test]
fn keeps_administrator_text_byte_for_byte() {
    for prefix in [
        &b""[..],
        b"# comment without newline",
        b"/existing rw,\n",
        b"\xff\n",
    ] {
        let updated = policy(Some(prefix))
            .and_then(|policy| {
                policy
                    .updated(&rule())
                    .map_err(|refusal| refusal.to_string())
            })
            .expect("the rule fits")
            .expect("the file stays");
        assert!(updated.starts_with(prefix));
        let edited = policy(Some(&updated)).expect("the section is intact");
        assert_eq!(edited.rules, rule());
        let empty = edited.updated(&[]).unwrap().unwrap();
        assert_eq!(
            empty,
            [prefix, b"\n# Palladium rules v1 existing []\n"].concat()
        );
        let cleared = policy(Some(&empty)).unwrap();
        assert_eq!(cleared.prefix, prefix);
        assert!(cleared.rules.is_empty());
        assert_eq!(cleared.updated(&[]), Ok(Some(empty)));
    }
    let created = policy(None).unwrap().updated(&rule()).unwrap().unwrap();
    let empty = policy(Some(&created))
        .unwrap()
        .updated(&[])
        .unwrap()
        .unwrap();
    assert_eq!(empty, b"\n# Palladium rules v1 new []\n");
    let cleared = policy(Some(&empty)).unwrap();
    assert!(cleared.rules.is_empty());
    assert_eq!(cleared.updated(&rule()), Ok(Some(created)));
    assert_eq!(policy(None).unwrap().updated(&[]), Ok(None));
}

#[test]
fn refuses_sections_edited_elsewhere() {
    let created = policy(None).unwrap().updated(&rule()).unwrap().unwrap();
    let text = String::from_utf8(created).unwrap();
    for edited in [
        format!("{text}# external edit"),
        text.replace("\"/srv/reports\" r,", "\"/srv/reports\" rw,"),
        text.replace("v1 new", "v1 other"),
        text.replace("\"read\"", "\"write\""),
        format!("/added r,{text}"),
        format!("{text}{text}"),
    ] {
        let refusal = policy(Some(edited.as_bytes())).expect_err(&edited);
        assert!(refusal.contains("outside this app"), "{refusal}");
    }
}

#[test]
fn accepts_nested_hats_and_child_profiles() {
    let text = "abi <abi/4.0>,\n@{BIN}={/bin,/usr/bin}\nprofile notes /usr/bin/notes flags=(attach_disconnected) { # main\n  /srv/{a,b}/** r,\n  ^worker {\n    /srv/worker r,\n  }\n  profile child {\n    /srv/child r,\n  }\n  include if exists <local/usr.bin.notes>\n}\n";
    let source = source(text).expect("one top-level profile");
    assert_eq!(source.name, "notes");
    let explanation = Policy::parse(source, None)
        .unwrap()
        .explain("usr.bin.notes");
    assert!(
        explanation
            .rules
            .iter()
            .any(|rule| rule.contains("separate rules for ^worker"))
    );
    assert!(
        !explanation
            .rules
            .iter()
            .any(|rule| rule.contains("/srv/child"))
    );
}

#[test]
fn refuses_ambiguous_profiles() {
    for text in [
        BASE.repeat(2),
        BASE.replace(" {", " flags=(unconfined) {"),
        BASE.replace(" {", " (kill) {"),
        BASE.replace("local/", "abstractions/"),
        BASE.replace("  #include", "  ^hat {\n  #include")
            .replace("}\n", "}\n}\n"),
        BASE.replace("}\n", "  /srv/late r,\n}\n"),
        BASE.replace("}\n", "}\n}\n"),
        BASE.replace("}\n", ""),
        "profile notes { include <local/usr.bin.notes> }\n".to_owned(),
    ] {
        assert!(source(&text).is_err(), "{text}");
    }
    let watched = source(&BASE.replace(" {", " flags=(audit, complain) {")).unwrap();
    assert!(watched.is_complain && !source(BASE).unwrap().is_complain);
    let required = source(&BASE.replace(" if exists", "")).unwrap();
    assert!(Policy::parse(required, None).is_err());
    for filename in [
        "../escape",
        "/etc/passwd",
        ".",
        "local/path",
        "-X",
        "",
        "notes.dpkg-old",
    ] {
        assert!(check_filename(filename).is_err(), "{filename}");
    }
}

#[test]
fn explains_common_declarations() {
    for (declaration, expected) in [
        (
            "audit deny owner \"/srv/My Notes/**\" rw,",
            "Block read, write · /srv/My Notes (all descendants) (owner only) (audited)",
        ),
        (
            "/opt/editor Ux,",
            "Allow run unconfined with a cleaned environment · /opt/editor",
        ),
        (
            "/opt/a rPx -> other,",
            "Allow read, run under a separate profile with a cleaned environment · /opt/a using other",
        ),
        (
            "/opt/a rPUx,",
            "Allow read, run under another profile or else unconfined · /opt/a",
        ),
        ("network inet6 stream,", "Allow IPv6 stream sockets"),
        (
            "signal (send) set=(term) peer=other,",
            "Allow signals · (send) set=(term) peer=other",
        ),
        (
            "deny capability sys_admin,",
            "Block Linux capability · sys_admin",
        ),
        ("set rlimit nofile <= 1024,", "Limits nofile to 1024"),
        (
            "include if exists <abstractions/base.d>",
            "Optional include abstractions/base.d",
        ),
    ] {
        assert_eq!(explain(declaration).as_deref(), Some(expected));
    }
    assert_eq!(explain("priority=5 /srv/a r,"), None);
}

#[test]
fn separates_existing_rules_from_managed_ones() {
    let text = BASE.replace(
        "  #include if",
        "  #include <abstractions/base>\n  /usr/share/notes/* r,\n  dbus send\n    bus=session\n    peer=(name=org.example),\n  priority=1 /srv/a r,\n  #include if",
    );
    let policy =
        Policy::parse(source(&text).unwrap(), Some(b"/srv/reports/ rw,".to_vec())).unwrap();
    let local = policy
        .updated(
            &serde_json::from_value::<Vec<Rule>>(
                json!([{"kind": "folder", "path": "/home/example", "access": "readonly"}]),
            )
            .unwrap(),
        )
        .unwrap();
    let explanation = Policy::parse(source(&text).unwrap(), local)
        .unwrap()
        .explain("usr.bin.notes");
    assert_eq!(
        explanation.rules,
        [
            "Includes common libraries, devices and basic system services",
            "Allow read · /usr/share/notes (direct files)",
            "Allow D-Bus messages · send bus=session peer=(name=org.example)",
            "Allow read, write · /srv/reports (folder itself)",
            "Some declarations need expert review. See the source for details.",
        ]
    );
    assert!(explanation.text.contains("priority=1"));
    assert!(!explanation.text.contains("/home/example"));
}

#[test]
fn distinguishes_loader_backups_from_editing_exclusions() {
    use palladium_domain::policy::is_loadable_profile_filename;

    for ignored in [
        "tool.dpkg-new",
        "tool.dpkg-extra",
        "tool.rpmnew",
        "tool.rpmsave",
        "tool.pacnew",
        "tool.pacsave",
        "tool.orig",
        "tool.rej",
        "tool~",
    ] {
        assert!(!is_loadable_profile_filename(ignored), "{ignored}");
    }
    assert!(is_loadable_profile_filename("tool.bak"));
    assert!(is_loadable_profile_filename("tool.old"));
}
