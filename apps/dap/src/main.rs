//! Palladium for Linux: the web app in a Tauri 2 window. It runs as the normal user. Changes go
//! through the root helper, which checks everything again.

mod commands;

use tracing_subscriber::EnvFilter;

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::overview,
            commands::review,
            commands::check,
            commands::apply,
            commands::check_addition,
            commands::check_set,
            commands::change,
            commands::pick,
            commands::path_kind,
            commands::resolve,
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        tracing::error!(error = %error, "dap.app.failed");
        std::process::exit(1);
    }
}
