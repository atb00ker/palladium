//! Commands of the assistant, and of the proposals that it and MCP clients leave. None of them
//! applies a proposal: the window sends the change a person reviewed to `commands::change`.

use std::sync::Arc;

use palladium_assistant::{Assistant, Settings, Status};
use palladium_native::System;
use palladium_tools::proposals::{Described, Proposals};
use tauri::State;
use tauri::ipc::Channel;

use crate::commands::{Failure, run};

type Shared<'a> = State<'a, Arc<Assistant>>;

#[tauri::command]
pub async fn proposals() -> Result<Vec<Described>, Failure> {
    run(|| Ok(folder()?.describe(&System::default()))).await
}

#[tauri::command]
pub async fn dismiss_proposal(id: String) -> Result<(), Failure> {
    run(move || Ok(folder()?.remove(&id)?)).await
}

#[tauri::command]
pub async fn assistant_status(assistant: Shared<'_>) -> Result<Status, Failure> {
    let assistant = Arc::clone(&assistant);
    run(move || Ok(assistant.status())).await
}

/// Saves the provider. Without a key the saved one stays.
#[tauri::command]
pub async fn configure_assistant(
    assistant: Shared<'_>,
    settings: Settings,
    key: Option<String>,
) -> Result<Status, Failure> {
    let assistant = Arc::clone(&assistant);
    run(move || Ok(assistant.configure(&settings, key.as_deref())?)).await
}

#[tauri::command]
pub async fn forget_assistant(assistant: Shared<'_>) -> Result<Status, Failure> {
    let assistant = Arc::clone(&assistant);
    run(move || Ok(assistant.forget()?)).await
}

#[tauri::command]
pub async fn assistant_models(
    assistant: Shared<'_>,
    settings: Settings,
    key: Option<String>,
) -> Result<Vec<String>, Failure> {
    let assistant = Arc::clone(&assistant);
    run(move || Ok(assistant.models(&settings, key.as_deref())?)).await
}

/// Answers a question. `steps` gets the title of each tool as it runs.
#[tauri::command]
pub async fn ask_assistant(
    assistant: Shared<'_>,
    question: String,
    steps: Channel<String>,
) -> Result<String, Failure> {
    let assistant = Arc::clone(&assistant);
    run(move || {
        let answer = assistant.ask(&System::default(), &folder()?, &question, &|step| {
            if let Err(error) = steps.send(step.to_owned()) {
                tracing::warn!(error = %error, "dap.assistant.step-lost");
            }
        })?;
        Ok(answer)
    })
    .await
}

#[tauri::command]
pub async fn stop_assistant(assistant: Shared<'_>) -> Result<(), Failure> {
    assistant.stop();
    Ok(())
}

#[tauri::command]
pub async fn reset_assistant(assistant: Shared<'_>) -> Result<(), Failure> {
    let assistant = Arc::clone(&assistant);
    run(move || {
        assistant.reset();
        Ok(())
    })
    .await
}

fn folder() -> Result<Proposals, Failure> {
    Proposals::of_user().ok_or_else(|| Failure::new("Your home folder is unknown."))
}
