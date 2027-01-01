//! Palladium in a Tauri 2 window under the person's account. System changes go through the
//! platform service or helper, which checks them again.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
mod assistant;
#[cfg(target_os = "linux")]
mod commands;
#[cfg(windows)]
mod windows;

use tracing_subscriber::EnvFilter;

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let builder = tauri::Builder::default().plugin(tauri_plugin_dialog::init());
    let result = register_commands(builder).run(tauri::generate_context!());
    if let Err(error) = result {
        tracing::error!(error = %error, "dca.app.failed");
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn register_commands(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    builder
        .manage(std::sync::Arc::new(
            palladium_assistant::Assistant::default(),
        ))
        .invoke_handler(tauri::generate_handler![
            commands::overview,
            commands::activity,
            commands::firewall_snapshot,
            commands::firewall_containers,
            commands::firewall_activity,
            commands::firewall_change,
            commands::review,
            commands::abstraction,
            commands::fragment,
            commands::preview_fragment,
            commands::fragment_source,
            commands::preview_fragment_source,
            commands::check,
            commands::authorization,
            commands::apply,
            commands::check_addition,
            commands::check_set,
            commands::check_switch,
            commands::change,
            commands::pick,
            commands::path_kind,
            commands::resolve,
            assistant::proposals,
            assistant::dismiss_proposal,
            assistant::assistant_status,
            assistant::configure_assistant,
            assistant::forget_assistant,
            assistant::assistant_models,
            assistant::ask_assistant,
            assistant::stop_assistant,
            assistant::reset_assistant,
        ])
}

#[cfg(windows)]
fn register_commands(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    builder.invoke_handler(tauri::generate_handler![
        windows::firewall_snapshot,
        windows::firewall_activity,
        windows::firewall_change,
        windows::dialogs::firewall_pick_executable,
        windows::dialogs::firewall_export_rules,
        windows::dialogs::firewall_import_rules,
    ])
}
