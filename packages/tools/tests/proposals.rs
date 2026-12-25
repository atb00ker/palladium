use std::fs;
use std::os::unix::fs::PermissionsExt;

use palladium_domain::policy::{Policy, Source};
use palladium_domain::rule::{Rule, Set};
use palladium_domain::set::RuleSet;
use palladium_native::System;
use palladium_native::change::Change;
use palladium_tools::proposals::Proposals;
use palladium_tools::rpc::Server;
use palladium_tools::{call, tools};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Fixture {
    folder: TempDir,
    system: System,
    proposals: Proposals,
}

fn fixture() -> Fixture {
    let folder = tempfile::tempdir().unwrap();
    let profiles = folder.path().join("apparmor.d");
    fs::create_dir_all(profiles.join("local")).unwrap();
    fs::create_dir_all(profiles.join("abstractions")).unwrap();
    fs::write(
        profiles.join("example"),
        "profile example /usr/bin/example {\n  include if exists <local/example>\n}\n",
    )
    .unwrap();
    Fixture {
        system: System {
            profiles,
            applications: Vec::new(),
            ..System::default()
        },
        proposals: Proposals::new(folder.path().join("data/proposals")),
        folder,
    }
}

fn addition(accept: bool) -> Change {
    serde_json::from_value(json!({"add": {
        "paths": ["/usr/bin/example"],
        "rules": [{"kind": "userns", "access": "allow"}],
        "accept_high_impact": accept,
    }}))
    .unwrap()
}

#[test]
fn proposals_are_private_and_never_confirm_a_risk() {
    let Fixture {
        folder,
        system,
        proposals,
    } = fixture();
    let proposal = proposals
        .add("Client\u{1b}[2J", "One\nTwo\u{7}\u{202e}", addition(true))
        .unwrap();
    let data = folder.path().join("data/proposals");
    let file = data.join(format!("{}.json", proposal.id));
    assert_eq!(data.metadata().unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);

    // Another program of the same user may write here too.
    let forged = fs::read_to_string(&file).unwrap().replace(
        "\"accept_high_impact\":false",
        "\"accept_high_impact\":true",
    );
    fs::write(&file, forged).unwrap();
    let described = &proposals.describe(&system)[0];
    assert_eq!(described.proposal.source, "Client [2J");
    assert_eq!(described.proposal.reason, "One Two");
    assert_eq!(described.added.len(), 1);
    assert!(
        matches!(&described.proposal.change, Change::Add(addition) if !addition.accept_high_impact)
    );

    assert!(proposals.remove("../example").is_err());
    proposals.remove(&proposal.id).unwrap();
    assert!(proposals.list().is_empty());
}

#[test]
fn waiting_proposals_are_limited() {
    let fixture = fixture();
    let proposals = &fixture.proposals;
    for _ in 0..20 {
        proposals.add("Client", "", addition(false)).unwrap();
    }
    assert!(proposals.add("Client", "", addition(false)).is_err());
}

#[test]
fn a_proposal_for_changed_rules_is_stale() {
    let Fixture {
        folder: _folder,
        system,
        proposals,
    } = fixture();
    let revision = system.show("example").unwrap().revision;
    let change = serde_json::from_value(json!({"edit": {
        "filename": "example",
        "revision": revision,
        "rules": [{"kind": "network", "access": "block"}],
    }}))
    .unwrap();
    proposals.add("Client", "", change).unwrap();
    let described = &proposals.describe(&system)[0];
    assert_eq!(described.title, "Change the rules of example");
    assert_eq!(described.problem, None);
    fs::write(system.profiles.join("local/example"), "# note\n").unwrap();
    assert!(proposals.describe(&system)[0].problem.is_some());
}

#[test]
fn a_rule_set_proposal_names_what_it_changes() {
    let Fixture {
        folder: _folder,
        system,
        proposals,
    } = fixture();
    let set = |is_default: bool, access: &str| {
        json!({"name": "Shared", "is_default": is_default, "rules": [
            {"kind": "network", "access": access},
        ]})
    };
    let stored: RuleSet = serde_json::from_value(set(true, "block")).unwrap();
    let sets = system.profiles.join("abstractions/palladium");
    fs::create_dir(&sets).unwrap();
    fs::write(sets.join("shared"), stored.text().unwrap()).unwrap();
    let uses = [Rule::Set(Set {
        name: "Shared".to_owned(),
    })];
    let source = Source::parse(
        "example",
        fs::read(system.profiles.join("example")).unwrap(),
    );
    let local = Policy::parse(source.unwrap(), None).unwrap().updated(&uses);
    fs::write(
        system.profiles.join("local/example"),
        local.unwrap().unwrap(),
    )
    .unwrap();

    let change = json!({"save_set": {
        "set": set(false, "allow"),
        "revision": system.sets()[0].revision,
    }});
    proposals
        .add("Client", "", serde_json::from_value(change).unwrap())
        .unwrap();
    let described = &proposals.describe(&system)[0];
    assert_eq!(
        described.title,
        "Change the rule set Shared and stop starting new applications with it"
    );
    assert_eq!(described.reaches, ["example"]);
    assert_eq!((described.added.len(), described.removed.len()), (1, 1));
}

#[test]
fn every_tool_answers_and_unknown_ones_do_not() {
    let Fixture {
        folder: _folder,
        system,
        proposals,
    } = fixture();
    for tool in tools() {
        assert!(call(&system, &proposals, "Client", tool.name, json!({})).is_some());
    }
    assert!(call(&system, &proposals, "Client", "apply", json!({})).is_none());
}

#[test]
fn speaks_mcp() {
    let Fixture {
        folder: _folder,
        system,
        proposals,
    } = fixture();
    let mut server = Server::new(system, proposals);
    let mut ask = |message: Value| server.answer(&message.to_string());
    let hello = ask(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "clientInfo": {"name": "client"},
        }}),
    )
    .unwrap();
    assert_eq!(hello["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(
        ask(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
        None
    );
    let listed = ask(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).unwrap();
    assert_eq!(
        listed["result"]["tools"].as_array().unwrap().len(),
        tools().len()
    );
    let mut run = |name: &str, arguments: Value| {
        ask(
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": name, "arguments": arguments,
            }}),
        )
        .unwrap()["result"]
            .clone()
    };
    let guide = run("describe_rules", json!({}));
    assert!(
        guide["structuredContent"]["guide"]
            .as_str()
            .is_some_and(|text| text.starts_with("`access` is") && text.contains("`userns`"))
    );
    assert_eq!(run("get_app", json!({"app": "../passwd"}))["isError"], true);
    assert_eq!(
        run("get_app", json!({"app": "example"}))["structuredContent"]["can_remove"],
        false
    );
    assert_eq!(
        ask(json!({"id": 4, "method": "nope"})).unwrap()["error"]["code"],
        -32601
    );
}
