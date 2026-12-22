//! Log lines as Linux 6.8 and dbus-daemon wrote them, and what Palladium makes of them.

use palladium_domain::denial::Denial;
use palladium_domain::rule::Rule;
use serde_json::{Value, json};

fn read(fields: &str) -> Denial {
    let line = format!(
        "audit: type=1400 audit(1797945133.867:28): apparmor=\"DENIED\" {fields} pid=125 comm=\"probe\""
    );
    Denial::parse(&line).unwrap()
}

fn file(name: &str, mask: &str) -> Denial {
    read(&format!(
        "operation=\"open\" class=\"file\" profile=\"notes\" name={name} requested_mask=\"{mask}\" denied_mask=\"{mask}\" fsuid=1000 ouid=1000"
    ))
}

#[test]
fn names_what_was_tried_and_the_smallest_rule() {
    for (fields, title, rule) in [
        (
            r#"operation="capable" class="cap" profile="notes" capability=1  capname="dac_override""#,
            "use the administrator privilege dac_override",
            json!({"kind": "capability", "name": "dac_override", "access": "allow"}),
        ),
        (
            r#"operation="exec" class="file" profile="notes" name="/srv/tool" requested_mask="x" denied_mask="x" fsuid=0 ouid=0"#,
            "run /srv/tool",
            json!({"kind": "execute", "path": "/srv/tool", "transition": "inherit"}),
        ),
        (
            r#"operation="create" class="net" profile="notes" family="inet" sock_type="stream" protocol=0 requested="create" denied="create""#,
            "use the internet or your network",
            json!({"kind": "network", "access": "allow"}),
        ),
        (
            r#"operation="signal" class="signal" profile="notes" requested_mask="send" denied_mask="send" signal=cont peer="unconfined""#,
            "send the signal cont to unconfined",
            json!({"kind": "signal", "action": "send", "signal": "cont", "peer": "unconfined", "access": "allow"}),
        ),
        (
            r#"operation="ptrace" class="ptrace" profile="notes" requested_mask="trace" denied_mask="trace" peer="unconfined""#,
            "control programs of unconfined",
            json!({"kind": "ptrace", "action": "trace", "peer": "unconfined", "access": "allow"}),
        ),
        (
            r#"operation="bind" class="net" info="failed local address match" error=-13 profile="notes" family="unix" sock_type="stream" protocol=0 requested="bind" denied="bind" addr="@abc""#,
            "offer the local connection abc",
            json!({"kind": "unix", "action": "listen", "name": "abc"}),
        ),
        (
            r#"operation="connect" class="net" profile="notes" family="unix" sock_type="stream" protocol=0 requested="send receive connect" denied="connect" addr=none peer_addr="@abc" peer="unconfined""#,
            "connect to the local connection abc",
            json!({"kind": "unix", "action": "connect", "name": "abc"}),
        ),
        (
            r#"operation="mount" class="mount" info="failed mntpnt match" error=-13 profile="notes" name="/srv/other/" fstype="tmpfs" srcname="tmpfs""#,
            "attach tmpfs at /srv/other",
            json!({"kind": "mount", "filesystem": "tmpfs", "source": "tmpfs", "target": "/srv/other", "access": "allow"}),
        ),
        (
            r#"operation="mount" class="mount" profile="notes" name="/srv/other/" srcname="/srv/photos/" flags="rw, bind""#,
            "attach /srv/photos at /srv/other",
            json!({"kind": "bind", "source": "/srv/photos", "target": "/srv/other", "access": "allow"}),
        ),
        (
            r#"operation="umount" class="mount" profile="notes" name="/srv/other/""#,
            "detach /srv/other",
            json!({"kind": "unmount", "target": "/srv/other", "access": "allow"}),
        ),
        (
            r#"operation="userns_create" class="namespace" profile="notes" requested="userns_create" denied="userns_create""#,
            "build its own sandbox",
            json!({"kind": "userns", "access": "allow"}),
        ),
        (
            r#"operation="uring_sqpoll" class="io_uring" profile="notes" requested="sqpoll" denied="sqpoll""#,
            "use a special option for fast input and output",
            json!({"kind": "io_uring", "action": "sqpoll", "access": "allow"}),
        ),
        (
            r#"operation="dbus_method_call"  bus="session" path="/org/freedesktop/secrets" interface="org.freedesktop.Secret.Service" member="OpenSession" mask="send" name="org.freedesktop.secrets" pid=7 label="notes" peer_pid=9 peer_label="unconfined""#,
            "use the desktop service org.freedesktop.secrets",
            json!({"kind": "dbus", "bus": "session", "action": "call", "name": "org.freedesktop.secrets", "access": "allow"}),
        ),
        (
            r#"operation="dbus_bind"  bus="session" name="org.example.Notes" mask="bind" pid=7 label="notes""#,
            "offer the desktop service org.example.Notes",
            json!({"kind": "dbus", "bus": "session", "action": "own", "name": "org.example.Notes", "access": "allow"}),
        ),
    ] {
        let denial = read(fields);
        assert_eq!(denial.profile, "notes");
        assert_eq!(denial.program, "probe");
        assert_eq!(denial.attempt.title, title);
        assert_eq!(json!(denial.attempt.rules), json!([rule]), "{title}");
        assert!(denial.attempt.exact.is_some() && denial.attempt.note.is_none());
    }
}

#[test]
fn offers_a_folder_only_where_that_stays_about_one_thing() {
    let kinds = |name: &str, mask: &str| -> Vec<(String, String, String)> {
        let text = |rule: &Value, key: &str| rule[key].as_str().unwrap_or_default().to_owned();
        file(&format!("\"{name}\""), mask)
            .attempt
            .rules
            .iter()
            .map(|rule: &Rule| json!(rule))
            .map(|rule| {
                (
                    text(&rule, "kind"),
                    text(&rule, "path"),
                    text(&rule, "access"),
                )
            })
            .collect()
    };
    let expect = |rules: &[(&str, &str, &str)]| -> Vec<(String, String, String)> {
        rules
            .iter()
            .map(|(kind, path, access)| {
                ((*kind).to_owned(), (*path).to_owned(), (*access).to_owned())
            })
            .collect()
    };
    let photo = "/home/alex/Pictures/one.jpg";
    assert_eq!(
        kinds(photo, "r"),
        expect(&[
            ("file", photo, "read"),
            ("children", "/home/alex/Pictures", "read"),
        ])
    );
    // A lock needs the rule for writing as well.
    assert_eq!(kinds(photo, "wk")[0].2, "write");
    assert_eq!(kinds(photo, "k")[0].2, "write");
    assert_eq!(
        kinds("/home/alex/Pictures/", "r"),
        expect(&[
            ("directory", "/home/alex/Pictures", "read"),
            ("folder", "/home/alex/Pictures", "read"),
        ])
    );
    for alone in [
        "/home/alex/notes.txt",
        "/home/alex/.config/settings",
        "/home/alex/.local/share/data",
        "/etc/passwd",
        "/usr/share/data",
        "/run/user/1000/bus",
        "/home/alex/.ssh/id_ed25519",
    ] {
        assert_eq!(kinds(alone, "r"), expect(&[("file", alone, "read")]));
    }
    assert_eq!(kinds("/home/alex/.config/app/settings", "w").len(), 2);
    assert!(
        file("\"/home/alex/.ssh/id_ed25519\"", "r")
            .attempt
            .note
            .is_some()
    );
}

#[test]
fn says_why_no_rule_helps() {
    for (name, mask) in [
        ("\"/proc/4711/status\"", "r"),
        ("\"home/alex/lost\"", "r"),
        ("\"/srv/one[1].txt\"", "r"),
        ("\"/srv/one\"", "l"),
    ] {
        let attempt = file(name, mask).attempt;
        assert_eq!((attempt.exact, attempt.rules.len()), (None, 0), "{name}");
        assert!(attempt.note.is_some());
    }
    let unnamed = read(
        r#"operation="create" class="net" profile="notes" family="unix" sock_type="stream" requested="create" denied="create" addr=none"#,
    );
    assert!(unnamed.attempt.note.unwrap().contains("Watch Only"));
    let sandbox = read(
        r#"operation="capable" class="cap" profile="unprivileged_userns" capability=21  capname="sys_admin""#,
    );
    assert!(sandbox.attempt.note.unwrap().contains("Add this app"));
    let bluetooth = read(
        r#"operation="create" class="net" profile="notes" family="bluetooth" sock_type="raw" requested="create" denied="create""#,
    );
    assert_eq!(bluetooth.attempt.title, "use a bluetooth connection");
    assert_eq!(bluetooth.attempt.exact, None);
}

#[test]
fn reads_encoded_text_without_letting_it_pose_as_something_else() {
    // "/srv/my docs/a.txt", as the kernel writes a path with a space.
    let spaced = file("2F7372762F6D7920646F63732F612E747874", "r");
    assert_eq!(spaced.attempt.title, "open /srv/my docs/a.txt");
    assert_eq!(spaced.attempt.rules.len(), 2);

    // A name that ends the field and starts new ones, then one that reads backwards.
    let posing = "/srv/x\" profile=\"other\" name=\"/srv/y";
    let hidden = "/srv/\u{202e}gpj.exe";
    for name in [posing, hidden] {
        let digits: String = name.bytes().map(|byte| format!("{byte:02X}")).collect();
        let denial = file(&digits, "r");
        assert_eq!(denial.profile, "notes");
        assert!(denial.attempt.rules.is_empty());
        assert!(!denial.attempt.title.contains('\u{202e}'));
    }
    let repeated =
        read(r#"operation="open" profile="notes" name="/srv/a" denied_mask="r" name="/srv/b""#);
    assert_eq!(repeated.attempt.title, "open /srv/a");
}

#[test]
fn follows_programs_started_while_watching() {
    let line = r#"audit: type=1400 audit(1.2:3): apparmor="ALLOWED" operation="file_mmap" class="file" profile="notes//null-/srv/tool" name="/srv/tool" pid=105 comm="tool" requested_mask="r" denied_mask="r" fsuid=0 ouid=0"#;
    let denial = Denial::parse(line).unwrap();
    assert_eq!((&*denial.profile, denial.was_allowed), ("notes", true));
    for other in [
        "apparmor=\"STATUS\" operation=\"profile_load\" profile=\"unconfined\" name=\"notes\"",
        "apparmor=\"DENIED\"",
        "usb 1-1: new device",
        "",
    ] {
        assert_eq!(Denial::parse(other), None);
    }
}

#[test]
fn knows_which_rules_decide_an_attempt() {
    let rule = |value: Value| -> Rule { serde_json::from_value(value).unwrap() };
    let path = |kind: &str, path: &str, access: &str| {
        rule(json!({"kind": kind, "path": path, "access": access}))
    };
    let read = path("file", "/srv/photos/one", "read");
    let write = path("file", "/srv/photos/one", "write");
    let list = path("directory", "/srv/photos", "read");
    let run = rule(json!({"kind": "execute", "path": "/srv/photos/one", "transition": "inherit"}));
    let tree = |access| path("folder", "/srv", access);
    assert!(tree("block").blocks(&read) && tree("block").blocks(&run));
    assert!(tree("readonly").blocks(&write) && !tree("readonly").blocks(&read));
    assert!(tree("write").allows(&write) && tree("write").allows(&list));
    assert!(!tree("read").allows(&write) && !tree("read").allows(&run));
    assert!(path("children", "/srv/photos", "read").allows(&list));
    assert!(!path("children", "/srv", "block").blocks(&read));
    assert!(!path("file", "/srv/photos", "block").blocks(&list));
    let own = rule(json!({"kind": "folder", "path": "/srv", "access": "read", "owner": true}));
    assert!(!own.allows(&read), "the file may belong to someone else");

    let network = |fields: Value| rule(fields);
    let stream = network(
        json!({"kind": "network", "family": "inet", "transport": "stream", "access": "allow"}),
    );
    let all = network(json!({"kind": "network", "access": "block"}));
    let other = network(json!({"kind": "network", "family": "inet6", "access": "block"}));
    assert!(all.blocks(&stream) && !other.blocks(&stream) && !all.allows(&stream));
    let any = network(json!({"kind": "network", "access": "allow"}));
    assert!(any.allows(&stream) && !stream.allows(&any));
}
