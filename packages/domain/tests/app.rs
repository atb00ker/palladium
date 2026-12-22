use palladium_domain::app::App;
use palladium_domain::attachment::Attachment;
use palladium_domain::policy::{Policy, Source, check_filename};
use palladium_domain::rule::Rule;
use palladium_domain::set::RuleSet;
use serde_json::json;

#[test]
fn writes_a_profile_it_can_edit_and_recognize() {
    for path in [
        "/home/alex/Apps/My Editor (2).AppImage",
        "/opt/été/run",
        "/usr/bin/vim",
    ] {
        let app = App::new(path).unwrap();
        check_filename(&app.filename()).unwrap();
        let text = app.profile().into_bytes();
        let source = Source::parse(&app.filename(), text.clone()).unwrap();
        assert_eq!(source.name, path);
        assert_eq!(App::parse(&app.filename(), &text), Some(app.clone()));
        assert_eq!(App::parse("palladium.other", &text), None);
        let edited = [&*text, b"# note\n"].concat();
        assert_eq!(App::parse(&app.filename(), &edited), None);
        assert!(Policy::parse(source, None).is_ok());
    }
    assert_ne!(
        App::new("/opt/a b").unwrap().filename(),
        App::new("/opt/a-b").unwrap().filename()
    );
    for path in ["vim", "/opt/*", "/opt/a\" {", "/opt/../x"] {
        assert!(App::new(path).is_err(), "{path}");
    }
}

#[test]
fn finds_the_programs_of_a_profile() {
    let firefox = "abi <abi/4.0>,\nprofile firefox /{usr/lib/firefox{,-esr},opt/firefox}/firefox{,-bin} flags=(unconfined) {\n  userns,\n}\n";
    let [profile] = &Attachment::read(firefox)[..] else {
        panic!("one profile");
    };
    assert!(profile.is_unconfined);
    assert_eq!(profile.programs().count(), 6);
    assert!(profile.covers("/usr/lib/firefox-esr/firefox-bin"));
    assert!(!profile.covers("/usr/lib/firefox"));

    let text = "/usr/bin/evince {\n  /usr/bin/sub {\n  }\n}\nprofile \"My App\" \"/opt/My App/run\" (complain) { # x\n}\nprofile helper {\n}\nprofile lib @{lib}/x/*/tool {\n}\n";
    let profiles = Attachment::read(text);
    assert_eq!(profiles.len(), 3);
    assert!(profiles[0].covers("/usr/bin/evince"));
    assert!(profiles[1].covers("/opt/My App/run") && !profiles[1].is_unconfined);
    assert!(profiles[2].covers("/usr/lib/x/1/tool"));
    assert!(!profiles[2].covers("/usr/lib/x/1/2/tool"));
    assert_eq!(profiles[2].programs().count(), 0);
}

#[test]
fn stores_rule_sets() {
    let set = |name: &str, rules| RuleSet {
        name: name.to_owned(),
        is_default: true,
        rules: serde_json::from_value::<Vec<Rule>>(rules).unwrap(),
    };
    let offline = set(
        "No Internet",
        json!([{"kind": "network", "access": "block"}]),
    );
    assert_eq!(offline.file().unwrap(), "no-internet");
    let text = offline.text().unwrap();
    assert!(text.ends_with("audit deny network inet,\naudit deny network inet6,\n"));
    assert_eq!(
        RuleSet::parse("no-internet", text.as_bytes()).unwrap(),
        offline
    );
    for (file, text) in [
        ("other", text.clone()),
        ("no-internet", text.replace("deny", "allow")),
        ("no-internet", format!("{text}file,\n")),
        ("no-internet", "file,\n".to_owned()),
    ] {
        assert!(
            RuleSet::parse(file, text.as_bytes()).is_err(),
            "{file}: {text}"
        );
    }
    for name in ["", " - ", "../x", "a\nb", "a>b"] {
        assert!(set(name, json!([])).text().is_err(), "{name}");
    }
    let nested = set("Outer", json!([{"kind": "set", "name": "No Internet"}]));
    assert!(nested.text().is_err());
}
