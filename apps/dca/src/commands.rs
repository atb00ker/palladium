//! What the window can ask for. The engine answers here or, for the Flatpak, outside the sandbox.
//! Each command works on a thread that may block: the parser takes a moment and an authorization
//! prompt waits for a person.

use palladium_domain::rule::Rule;
use palladium_host::{Call, Failure, FirewallOperation, PathKind};
use palladium_native::change::{Addition, Change, SavedSet};
use palladium_native::commit::Request;
use palladium_native::fragment::{FragmentEdit, SourceDraft, Target};
use palladium_native::mode::Switch;
use serde_json::{Value, json};
use tauri::async_runtime::spawn_blocking;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;

type Answer = Result<Value, Failure>;

#[tauri::command]
pub async fn overview() -> Answer {
    ask(Call::Overview).await
}

#[tauri::command]
pub async fn firewall_snapshot() -> Answer {
    ask(Call::FirewallSnapshot).await
}

#[tauri::command]
pub async fn firewall_containers() -> Answer {
    ask(Call::FirewallContainers).await
}

#[tauri::command]
pub async fn firewall_activity(filter: palladium_host::ActivityFilter) -> Answer {
    ask(Call::FirewallActivity(filter)).await
}

#[tauri::command]
pub async fn firewall_change(operation: FirewallOperation) -> Answer {
    ask(Call::FirewallChange(operation)).await
}

#[tauri::command]
pub async fn activity() -> Answer {
    ask(Call::Activity).await
}

#[tauri::command]
pub async fn fragment(target: Target) -> Answer {
    ask(Call::Fragment(target)).await
}

#[tauri::command]
pub async fn preview_fragment(edit: FragmentEdit) -> Answer {
    ask(Call::PreviewFragment(edit)).await
}

#[tauri::command]
pub async fn fragment_source(target: Target) -> Answer {
    ask(Call::FragmentSource(target)).await
}

#[tauri::command]
pub async fn preview_fragment_source(draft: SourceDraft) -> Answer {
    ask(Call::PreviewFragmentSource(draft)).await
}

#[tauri::command]
pub async fn abstraction(name: String) -> Answer {
    ask(Call::Abstraction(name)).await
}

#[tauri::command]
pub async fn review(rules: Vec<Rule>) -> Answer {
    ask(Call::Review(rules)).await
}

#[tauri::command]
pub async fn check(request: Request) -> Answer {
    ask(Call::Check(request)).await
}

#[tauri::command]
pub async fn authorization(change: Change) -> Answer {
    ask(Call::Authorization(change)).await
}

#[tauri::command]
pub async fn apply(request: Request, summary: String) -> Answer {
    ask(Call::Apply { request, summary }).await
}

#[tauri::command]
pub async fn check_addition(addition: Addition) -> Answer {
    ask(Call::CheckAddition(addition)).await
}

#[tauri::command]
pub async fn check_set(saved: SavedSet) -> Answer {
    ask(Call::CheckSet(saved)).await
}

#[tauri::command]
pub async fn check_switch(switch: Switch) -> Answer {
    ask(Call::CheckSwitch(switch)).await
}

#[tauri::command]
pub async fn change(change: Change, summary: String) -> Answer {
    ask(Call::Change { change, summary }).await
}

#[tauri::command]
pub async fn resolve(path: String) -> Answer {
    ask(Call::Resolve(path)).await
}

#[tauri::command]
pub async fn path_kind(path: String) -> Answer {
    ask(Call::PathKind(path)).await
}

/// Shows the desktop's own file or folder picker. Nothing when the person cancelled.
#[tauri::command]
pub async fn pick(app: AppHandle, kind: PathKind) -> Answer {
    if palladium_host::is_sandboxed() {
        return ask(Call::Pick(kind)).await;
    }
    run(move || {
        let mut picker = app.dialog().file();
        if let Some(window) = app.get_webview_window("main") {
            picker = picker.set_parent(&window);
        }
        let picked = match kind {
            PathKind::File => picker.set_title("Choose a File").blocking_pick_file(),
            PathKind::Folder => picker.set_title("Choose a Folder").blocking_pick_folder(),
        };
        let Some(picked) = picked else {
            return Ok(Value::Null);
        };
        // AppArmor sees the path behind any links.
        picked
            .into_path()
            .ok()
            .and_then(|path| path.canonicalize().ok())
            .and_then(|path| path.into_os_string().into_string().ok())
            .map(|path| json!(path))
            .ok_or_else(|| {
                Failure::new(
                    "This path could not be resolved. Choose an accessible file or folder.",
                )
            })
    })
    .await
}

pub async fn ask(call: Call) -> Answer {
    run(move || palladium_host::ask(call)).await
}

pub async fn run<Output: Send + 'static>(
    work: impl FnOnce() -> Result<Output, Failure> + Send + 'static,
) -> Result<Output, Failure> {
    spawn_blocking(work).await.unwrap_or_else(|error| {
        tracing::error!(error = %error, "dca.command.failed");
        Err(Failure::stopped())
    })
}
