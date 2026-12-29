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

#[test]
fn the_windows_window_can_run_only_its_registered_commands() {
    let capability = read("capabilities/windows-firewall.json");
    assert_eq!(capability["platforms"], json!(["windows"]));
    assert_eq!(capability["windows"], json!(["main"]));
    assert!(capability.get("remote").is_none());
    assert_eq!(capability["permissions"], json!(["allow-windows-firewall"]));

    let permission = include_str!("../acl/windows.toml");
    assert!(permission.contains("identifier = \"allow-windows-firewall\""));
    let names = permission
        .lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\","));
    let handlers = include_str!("../src/main.rs").lines().filter_map(|line| {
        let command = line.trim().strip_prefix("windows::")?.strip_suffix(',')?;
        command.rsplit("::").next()
    });
    assert!(names.eq(handlers));
}

#[test]
fn the_windows_window_starts_under_the_callers_token() {
    let manifest = include_str!("../windows-app-manifest.xml");
    assert!(manifest.contains("requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\""));
}
