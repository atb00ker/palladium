use palladium_native::FORMAT_VERSION;
use palladium_native::change::REQUEST_LIMIT;
use serde_json::{Value, json};

use crate::Call;
use crate::client::answer_alone;
use crate::service::reply;

fn send(version: &str, call: &str) -> Value {
    serde_json::from_str(&reply(version, call)).unwrap()
}

#[test]
fn answers_only_the_same_version() {
    let call = r#"{"path_kind": "/"}"#;
    assert_eq!(send(FORMAT_VERSION, call), json!({"answer": "folder"}));
    assert_eq!(
        send("0.0.0", call),
        json!({"other_version": FORMAT_VERSION})
    );
}

#[test]
fn refuses_what_is_no_question_of_the_window() {
    let long = format!(r#"{{"resolve": "{}"}}"#, "a".repeat(REQUEST_LIMIT));
    for (call, message) in [
        ("", "Invalid request."),
        (r#"{"run": "/bin/sh"}"#, "Invalid request."),
        (
            r#"{"firewall_containers": {"target": "other-owner"}}"#,
            "Invalid request.",
        ),
        (
            r#"{"change": {"edit": {"filename": "a", "revision": "", "rules": [], "policy": "file,"}}}"#,
            "Invalid request.",
        ),
        (&long, "Request too large."),
        (
            r#"{"tool": {"name": "apply", "arguments": {}}}"#,
            "There is no such tool.",
        ),
        (
            r#"{"check": {"filename": "../passwd", "revision": "", "rules": []}}"#,
            "Choose an installed profile.",
        ),
    ] {
        assert_eq!(
            send(FORMAT_VERSION, call)["failure"],
            json!({"is_cancelled": false, "message": message})
        );
    }
}

#[test]
fn leaves_practice_mode_without_the_service() {
    let overview = answer_alone(Call::Overview, "Install it.").unwrap();
    assert_eq!(overview["problem"], "Install it.");
    assert_eq!(overview["profiles"], json!([]));
    assert_eq!(overview["setup"]["helper_problem"], "Install it.");
    assert_eq!(
        overview["setup"]["checks"],
        json!([{"step": "helper", "is_done": false}])
    );
    let rules: Call =
        serde_json::from_value(json!({"review": [{"kind": "network", "access": "block"}]}))
            .unwrap();
    assert_eq!(
        answer_alone(rules, "").unwrap()["rules"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    let containers: Call = serde_json::from_value(json!("firewall_containers")).unwrap();
    assert_eq!(
        answer_alone(containers, "Install it.").unwrap_err().message,
        "Install it."
    );
    let program = Call::Resolve("/usr/bin/env".to_owned());
    assert_eq!(
        answer_alone(program, "Install it.").unwrap_err().message,
        "Install it."
    );
}
