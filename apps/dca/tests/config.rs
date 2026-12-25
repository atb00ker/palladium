//! Checks of `tauri.conf.json` and the permissions that keep the window local and unprivileged.

use serde_json::{Value, json};

fn read(path: &str) -> Value {
    let text = std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR")))
        .expect("the file is readable");
    serde_json::from_str(&text).expect("the file is valid JSON")
}

#[test]
fn content_policy_reaches_no_remote_origin() {
    let config = read("tauri.conf.json");
    let policy = config["app"]["security"]["csp"]
        .as_object()
        .expect("a policy");
    assert_eq!(policy["connect-src"], "'self' ipc: http://ipc.localhost");
    for (directive, sources) in policy {
        let sources = sources.as_str().expect("sources");
        assert!(
            directive == "connect-src" || !sources.contains("http"),
            "{directive} allows a remote origin: {sources}"
        );
    }
}

#[test]
fn the_window_gets_no_file_shell_or_dialog_permission() {
    let capability = read("capabilities/default.json");
    assert_eq!(
        capability["permissions"],
        json!(["core:default", "core:window:allow-destroy"])
    );
}
