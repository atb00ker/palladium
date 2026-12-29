//! Palladium for Linux: the web app in a Tauri 2 window. It runs as the normal user. Changes go
//! through the root helper, which checks everything again.

mod assistant;
mod commands;

use tracing_subscriber::EnvFilter;

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(std::sync::Arc::new(
            palladium_assistant::Assistant::default(),
        ))
        .invoke_handler(tauri::generate_handler![
            commands::overview,
            commands::activity,
            commands::firewall_snapshot,
            commands::firewall_activity,
            commands::firewall_change,
            commands::review,
            commands::abstraction,
            commands::fragment,
            commands::preview_fragment,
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
        .run(tauri::generate_context!());
    if let Err(error) = result {
        tracing::error!(error = %error, "dca.app.failed");
        std::process::exit(1);
    }
}
