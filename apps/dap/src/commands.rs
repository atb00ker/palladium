//! What the window can ask for. Each command works on a thread that may block: the parser takes
//! a moment and an authorization prompt waits for a person.

use std::path::{Path, PathBuf};

use palladium_domain::features::Coverage;
use palladium_domain::rule::{Preview, Rule};
use palladium_native::activity::Activity;
use palladium_native::applications::Applications;
use palladium_native::change::{Addition, Change, SavedSet};
use palladium_native::commit::Request;
use palladium_native::desktop::{Discovery, Profile};
use palladium_native::mode::Switch;
use palladium_native::sets::StoredSet;
use palladium_native::setup::Setup;
use palladium_native::{Error, System};
use serde::{Deserialize, Serialize};
use tauri::async_runtime::spawn_blocking;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;

/// Everything the window shows about this machine.
#[derive(Serialize)]
pub struct Overview {
    #[serde(flatten)]
    discovery: Discovery,
    /// Nothing when the kernel does not say what it enforces.
    coverage: Option<Vec<Coverage>>,
    abstractions: Vec<String>,
    applications: Applications,
    sets: Vec<StoredSet>,
    setup: Setup,
    /// The person's own folder, for rules about private files.
    home: Option<PathBuf>,
}

#[derive(Serialize)]
pub struct Failure {
    is_cancelled: bool,
    message: String,
}

impl Failure {
    pub fn new(message: &str) -> Self {
        Self {
            is_cancelled: false,
            message: message.to_owned(),
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            is_cancelled: matches!(error, Error::Cancelled),
            message: error.to_string(),
        }
    }
}

impl From<palladium_assistant::Error> for Failure {
    fn from(error: palladium_assistant::Error) -> Self {
        Self {
            is_cancelled: matches!(error, palladium_assistant::Error::Stopped),
            message: error.to_string(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    File,
    Folder,
}

#[tauri::command]
pub async fn overview() -> Result<Overview, Failure> {
    run(|| {
        let system = System::default();
        Ok(Overview {
            discovery: system.discover(),
            coverage: system.coverage().ok(),
            abstractions: system.abstractions(),
            applications: system.applications(),
            sets: system.sets(),
            setup: system.setup(),
            home: std::env::home_dir(),
        })
    })
    .await
}

/// What happens now, which changes without any change to the rules.
#[tauri::command]
pub async fn activity() -> Result<Activity, Failure> {
    run(|| Ok(System::default().activity())).await
}

#[tauri::command]
pub async fn review(rules: Vec<Rule>) -> Result<Preview, Failure> {
    run(move || Ok(System::default().preview(&rules).map_err(Error::from)?)).await
}

#[tauri::command]
pub async fn check(request: Request) -> Result<(), Failure> {
    run(move || Ok(System::default().check(&request)?)).await
}

#[tauri::command]
pub async fn apply(request: Request) -> Result<Profile, Failure> {
    run(move || Ok(System::default().apply(&request)?)).await
}

#[tauri::command]
pub async fn check_addition(addition: Addition) -> Result<(), Failure> {
    run(move || Ok(System::default().check_addition(&addition)?)).await
}

#[tauri::command]
pub async fn check_set(saved: SavedSet) -> Result<(), Failure> {
    run(move || Ok(System::default().check_set(&saved)?)).await
}

#[tauri::command]
pub async fn check_switch(switch: Switch) -> Result<(), Failure> {
    run(move || Ok(System::default().check_switch(&switch)?)).await
}

/// Asks for authorization, then changes programs or rule sets.
#[tauri::command]
pub async fn change(change: Change) -> Result<(), Failure> {
    run(move || Ok(System::default().authorize(&change)?)).await
}

/// Shows the desktop's own file or folder picker. Nothing when the person cancelled.
#[tauri::command]
pub async fn pick(app: AppHandle, kind: PathKind) -> Result<Option<String>, Failure> {
    run(move || {
        let mut picker = app.dialog().file();
        if let Some(window) = app.get_webview_window("main") {
            picker = picker.set_parent(&window);
        }
        let picked = match kind {
            PathKind::File => picker.set_title("Choose a File").blocking_pick_file(),
            PathKind::Folder => picker.set_title("Choose a Folder").blocking_pick_folder(),
        };
        // AppArmor sees the path behind any links.
        picked
            .map(|path| {
                path.into_path()
                    .ok()
                    .and_then(|path| path.canonicalize().ok())
                    .and_then(|path| path.into_os_string().into_string().ok())
                    .ok_or_else(|| {
                        Failure::new(
                            "This path could not be resolved. Choose an accessible file or folder.",
                        )
                    })
            })
            .transpose()
    })
    .await
}

/// The path of a file behind any links. Nothing when there is none.
#[tauri::command]
pub async fn resolve(path: String) -> Result<Option<String>, Failure> {
    run(move || {
        Ok(Path::new(&path)
            .canonicalize()
            .ok()
            .filter(|path| path.is_file())
            .and_then(|path| path.into_os_string().into_string().ok()))
    })
    .await
}

/// What a path leads to now. Nothing when it does not exist or cannot be read.
#[tauri::command]
pub async fn path_kind(path: String) -> Result<Option<PathKind>, Failure> {
    run(move || {
        Ok(Path::new(&path).metadata().ok().map(|metadata| {
            if metadata.is_dir() {
                PathKind::Folder
            } else {
                PathKind::File
            }
        }))
    })
    .await
}

pub async fn run<Output: Send + 'static>(
    work: impl FnOnce() -> Result<Output, Failure> + Send + 'static,
) -> Result<Output, Failure> {
    spawn_blocking(work).await.unwrap_or_else(|error| {
        tracing::error!(error = %error, "dap.command.failed");
        Err(Failure::new(
            "Palladium stopped unexpectedly. Refresh before retrying.",
        ))
    })
}
