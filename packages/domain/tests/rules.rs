use palladium_domain::features::Features;
use palladium_domain::rule::{Impact, Rule, render};
use serde_json::{Value, json};

fn rules(items: Value) -> Vec<Rule> {
    serde_json::from_value(items).expect("the rules are well formed")
}

fn policy(items: Value) -> String {
    render(&rules(items)).expect("the rules are accepted")
}

fn refusal(items: Value) -> String {
    render(&rules(items))
        .expect_err("the rules are refused")
        .to_string()
}

#[test]
fn shows_ambiguous_path_characters_without_changing_the_policy_path() {
    let path = "/srv/a\u{2028}b\u{2029}c\u{3164}d";
    let rules = rules(json!([{"kind":"file","path":path,"access":"block"}]));
    assert!(render(&rules).unwrap().contains(path));
    assert!(
        rules[0]
            .review()
            .title
            .contains("/srv/a[U+2028]b[U+2029]c[U+3164]d")
    );
}

#[test]
fn quotes_paths_and_covers_folders() {
    assert_eq!(
        policy(json!([
            {"kind": "file", "path": "/home/alex/My Notes", "access": "read"},
            {"kind": "folder", "path": "/srv/public", "access": "write"},
            {"kind": "file", "path": "/srv/own", "access": "write", "owner": true},
        ])),
        "\"/home/alex/My Notes\" r,\n\"/srv/public/\" rwk,\n\"/srv/public/**\" rwk,\nowner \"/srv/own\" rwk,\n"
    );
}

#[test]
fn limits_folder_reach() {
    for (kind, patterns) in [
        ("directory", vec!["/"]),
        ("children", vec!["/", "/*"]),
        ("folder", vec!["/", "/**"]),
    ] {
        let expected: String = patterns
            .iter()
            .map(|pattern| {
                format!("\"/srv/Photos{pattern}\" r,\naudit deny \"/srv/Photos{pattern}\" wlk,\n")
            })
            .collect();
        let rule = json!([{"kind": kind, "path": "/srv/Photos", "access": "readonly"}]);
        assert_eq!(policy(rule), expected);
    }
}

#[test]
fn renders_guided_rules() {
    for (rule, expected) in [
        (
            json!({"kind": "execute", "path": "/usr/bin/convert", "transition": "inherit"}),
            "\"/usr/bin/convert\" mrix,\n",
        ),
        (
            json!({"kind": "execute", "path": "/usr/bin/convert", "transition": "profile", "profile": "convert"}),
            "\"/usr/bin/convert\" Px -> \"convert\",\n",
        ),
        (
            json!({"kind": "execute", "path": "/usr/bin/convert", "transition": "block"}),
            "audit deny \"/usr/bin/convert\" x,\n",
        ),
        (
            json!({"kind": "network", "access": "block"}),
            "audit deny network inet,\naudit deny network inet6,\n",
        ),
        (
            json!({"kind": "network", "family": "inet6", "transport": "stream", "access": "allow"}),
            "network inet6 stream,\n",
        ),
        (
            json!({"kind": "dbus", "bus": "session", "action": "call", "name": "org.example.Notes", "interface": "org.example.Notes", "member": "Open", "access": "allow"}),
            "dbus send bus=session interface=\"org.example.Notes\" member=\"Open\" peer=(name=\"org.example.Notes\"),\n",
        ),
        (
            json!({"kind": "signal", "action": "send", "signal": "term", "peer": "helper", "access": "allow"}),
            "signal send set=(term) peer=\"helper\",\n",
        ),
        (
            json!({"kind": "limit", "resource": "cpu", "value": 60}),
            "set rlimit cpu <= 60s,\n",
        ),
        (
            json!({"kind": "abstraction", "name": "fonts"}),
            "include <abstractions/fonts>\n",
        ),
    ] {
        assert_eq!(policy(json!([rule])), expected);
    }
}

#[test]
fn refuses_policy_syntax_in_every_field() {
    for path in [
        "",
        "/",
        "here",
        "/a/../b",
        "/.",
        "/a//b",
        "//root",
        "/x/",
        "/a/**",
        "/f?",
        "/[12]",
        "/{a,b}",
        "/x\\n",
        "/@{HOME}",
        "/raw\" rwk,",
        "/a\nb",
        "/a\0",
        "/x\u{202e}",
        &"/long".repeat(900),
    ] {
        for rule in [
            json!({"kind": "file", "path": path, "access": "read"}),
            json!({"kind": "execute", "path": path, "transition": "inherit"}),
            json!({"kind": "bind", "source": "/srv", "target": path, "access": "allow"}),
            json!({"kind": "unmount", "target": path, "access": "allow"}),
        ] {
            refusal(json!([rule]));
        }
    }
    for name in ["", "a b", "a\"", "*", "a,", "a\n", "@{x}", "a)"] {
        for rule in [
            json!({"kind": "unix", "action": "connect", "name": name}),
            json!({"kind": "signal", "action": "send", "peer": name, "access": "allow"}),
            json!({"kind": "ptrace", "action": "read", "peer": name, "access": "allow"}),
            json!({"kind": "dbus", "bus": "system", "action": "own", "name": name, "access": "allow"}),
            json!({"kind": "dbus", "bus": "system", "action": "receive", "interface": name, "access": "allow"}),
            json!({"kind": "mount", "filesystem": name, "source": "none", "target": "/srv", "access": "allow"}),
            json!({"kind": "mount", "filesystem": "tmpfs", "source": name, "target": "/srv", "access": "allow"}),
            json!({"kind": "abstraction", "name": name}),
            json!({"kind": "execute", "path": "/srv/x", "transition": "profile", "profile": name}),
        ] {
            refusal(json!([rule]));
        }
    }
    for name in ["../base", "/base", "a//b", ".hidden"] {
        refusal(json!([{"kind": "abstraction", "name": name}]));
    }
}

#[test]
fn refuses_unknown_kinds_and_fields() {
    for rule in [
        json!({"kind": "file", "path": "/etc", "access": "allow"}),
        json!({"kind": "file", "path": "/etc", "access": "read", "extra": "deny"}),
        json!({"kind": "raw", "text": "capability,"}),
        json!({"kind": "network", "path": "", "access": "block"}),
        json!({"kind": "capability", "name": "everything", "access": "allow"}),
        json!({"kind": "limit", "resource": "nofile", "value": -1}),
    ] {
        assert!(
            serde_json::from_value::<Rule>(rule.clone()).is_err(),
            "{rule}"
        );
    }
    for rule in [
        json!({"kind": "dbus", "bus": "system", "action": "call", "access": "allow"}),
        json!({"kind": "execute", "path": "/srv/x", "transition": "inherit", "profile": "other"}),
        json!({"kind": "limit", "resource": "rtprio", "value": 100}),
        json!({"kind": "limit", "resource": "nofile", "value": u64::MAX}),
    ] {
        refusal(json!([rule]));
    }
    let file = json!({"kind": "file", "path": "/srv/x", "access": "read"});
    assert!(refusal(json!(vec![file; 65])).contains("64"));
}

#[test]
fn allows_block_exceptions_inside_folders() {
    let photo = json!({"kind": "file", "path": "/photos/portrait", "access": "read"});
    let private = json!({"kind": "folder", "path": "/photos/private", "access": "block"});
    for kind in ["directory", "children", "folder"] {
        let parent = json!({"kind": kind, "path": "/photos", "access": "read"});
        for order in [json!([private, parent]), json!([parent, private])] {
            assert!(policy(order).contains("audit deny \"/photos/private/**\""));
        }
        let both = json!([parent, photo]);
        if kind == "directory" {
            assert!(policy(both).contains("\"/photos/portrait\" r,"));
        } else {
            assert!(refusal(both).contains("overlaps"));
        }
    }
    let inside = json!({"kind": "file", "path": "/photos/private/x", "access": "read"});
    assert!(refusal(json!([inside, private])).contains("broader block"));
    let beside = json!({"kind": "file", "path": "/photos/private2", "access": "read"});
    policy(json!([private, beside]));
}

#[test]
fn refuses_repeated_and_hidden_rules() {
    let block = json!({"kind": "network", "access": "block"});
    let stream = json!({"kind": "network", "transport": "stream", "access": "allow"});
    assert!(refusal(json!([block, stream])).contains("broader block"));
    assert!(refusal(json!([stream, block])).contains("broader block"));
    assert!(refusal(json!([block, block])).contains("already has a rule"));
    let allow = json!({"kind": "network", "access": "allow"});
    assert!(refusal(json!([allow, stream])).contains("broader rule"));
    let raw = json!({"kind": "network", "transport": "raw", "access": "block"});
    policy(json!([allow, raw]));

    let folder = json!({"kind": "folder", "path": "/opt/tools", "access": "block"});
    let run = json!({"kind": "execute", "path": "/opt/tools/run", "transition": "inherit"});
    assert!(refusal(json!([folder, run])).contains("broader block"));
    assert!(refusal(json!([run, folder])).contains("broader block"));
    let read = json!({"kind": "folder", "path": "/opt/tools", "access": "read"});
    policy(json!([read, run]));
}

#[test]
fn marks_rules_that_undo_confinement() {
    for (rule, impact) in [
        (
            json!({"kind": "execute", "path": "/bin/sh", "transition": "unconfined"}),
            Impact::High,
        ),
        (
            json!({"kind": "execute", "path": "/bin/sh", "transition": "inherit"}),
            Impact::Standard,
        ),
        (
            json!({"kind": "capability", "name": "sys_admin", "access": "allow"}),
            Impact::High,
        ),
        (
            json!({"kind": "capability", "name": "sys_admin", "access": "block"}),
            Impact::Standard,
        ),
        (
            json!({"kind": "capability", "name": "wake_alarm", "access": "allow"}),
            Impact::Standard,
        ),
        (json!({"kind": "userns", "access": "allow"}), Impact::High),
        (
            json!({"kind": "dbus", "bus": "session", "action": "call", "name": "org.freedesktop.systemd1", "access": "allow"}),
            Impact::High,
        ),
        (
            json!({"kind": "dbus", "bus": "session", "action": "call", "name": "org.freedesktop.systemd1", "access": "block"}),
            Impact::Standard,
        ),
        (
            json!({"kind": "dbus", "bus": "session", "action": "call", "name": "org.freedesktop.Notifications", "access": "allow"}),
            Impact::Standard,
        ),
        (json!({"kind": "abstraction", "name": "base"}), Impact::High),
    ] {
        assert_eq!(rules(json!([rule]))[0].impact(), impact, "{rule}");
    }
}

#[test]
fn reviews_dbus_services_that_can_start_other_programs() {
    let make = |name, member, access| {
        rules(json!([{"kind":"dbus","bus":"session","action":"call","name":name,"member":member,"access":access}]))
            .pop().unwrap().review()
    };
    for service in [
        "org.gnome.Terminal",
        "org.kde.konsole",
        "org.freedesktop.DBus",
    ] {
        assert_eq!(
            make(service, None, "allow").impact,
            Impact::High,
            "{service}"
        );
        assert_eq!(
            make(service, None, "block").impact,
            Impact::Standard,
            "{service}"
        );
    }
    let metadata = make("org.freedesktop.DBus", Some("ListNames"), "allow");
    assert_eq!(metadata.impact, Impact::Standard);
    assert!(!metadata.effect.contains("recognize"));

    let unknown = make("org.example.DocumentService", None, "allow");
    assert_eq!(unknown.impact, Impact::Standard);
    assert!(unknown.effect.contains("may start programs"));
    assert!(
        !make("org.example.DocumentService", None, "block")
            .effect
            .contains("may start programs")
    );
}

#[test]
fn follows_kernel_features() {
    let socket = rules(json!([{"kind": "network", "access": "block"}]));
    let bus = rules(json!([
        {"kind": "dbus", "bus": "session", "action": "own", "name": "org.example.App", "access": "allow"}
    ]));
    let mut features = Features::default();
    assert!(features.check(&socket).is_err());
    features.insert("network_v9/af_mask", "unix inet");
    assert!(features.check(&socket).is_err());
    features.insert("network_v9/af_mask", "unix inet inet6\n");
    features.check(&socket).expect("both families are mediated");
    let refusal = features
        .check(&bus)
        .expect_err("this kernel has no D-Bus mediation");
    assert!(refusal.to_string().contains("D-Bus"));
    let supported: Vec<_> = features
        .coverage()
        .into_iter()
        .filter(|coverage| coverage.is_supported)
        .map(|coverage| coverage.category)
        .collect();
    assert_eq!(supported, ["network sockets"]);
}

#[test]
fn location_protection_is_explicit_and_needs_mount_mediation() {
    let path = "/srv/photos/album";
    let regular = rules(json!([{"kind": "folder", "path": path, "access": "block"}]));
    let protected = rules(
        json!([{"kind": "folder", "path": path, "access": "block", "protect_location": true}]),
    );

    let policy = render(&protected).unwrap();
    assert!(policy.starts_with(&render(&regular).unwrap()));
    assert!(policy.contains("audit deny \"/srv/photos/\" w,"));
    assert!(policy.contains("audit deny mount \"/srv/photos/\" -> /**,"));
    assert!(policy.contains("audit deny mount \"/srv/photos/album/**\" -> /**,"));
    assert!(!policy.contains("deny userns"));
    assert!(protected[0].review().title.contains("location protected"));

    let mut features = Features::default();
    assert!(features.check(&regular).is_ok());
    assert!(
        features
            .check(&protected)
            .unwrap_err()
            .to_string()
            .contains("mount")
    );
    features.insert("mount/mask", "mount");
    features.check(&protected).unwrap();

    for (access, owner) in [("block", true), ("read", false), ("write", false)] {
        let incompatible = rules(
            json!([{"kind":"file","path":path,"access":access,"owner":owner,"protect_location":true}]),
        );
        assert!(render(&incompatible).is_err());
    }
}

#[test]
fn blocks_calls_to_an_exact_object_and_interface() {
    let base = json!({
        "kind": "dbus", "bus": "session", "action": "call",
        "path": "/org/example/Object", "interface": "org.example.Interface", "access": "block"
    });
    let mut scoped = base.clone();
    scoped["by_object"] = json!(true);
    let parsed = rules(json!([scoped]));
    assert_eq!(
        render(&parsed).unwrap(),
        "audit deny dbus send bus=session path=\"/org/example/Object\" interface=\"org.example.Interface\",\n"
    );
    assert!(
        parsed[0]
            .review()
            .effect
            .contains("regardless of the destination name")
    );
    for (field, value) in [
        ("access", json!("allow")),
        ("action", json!("receive")),
        ("path", json!(null)),
        ("interface", json!(null)),
        ("name", json!("org.example.Service")),
    ] {
        let mut invalid = scoped.clone();
        invalid[field] = value;
        assert!(render(&rules(json!([invalid]))).is_err());
    }
    assert!(render(&rules(json!([base.clone()]))).is_err());
    let mut named = base;
    named["name"] = json!("org.example.Service");
    let parsed = rules(json!([named]));
    assert!(
        render(&parsed)
            .unwrap()
            .contains("peer=(name=\"org.example.Service\")")
    );
    assert!(parsed[0].review().effect.contains("specified service name"));
}
