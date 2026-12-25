//! Commands of the assistant, and of the proposals that it and MCP clients leave. None of them
//! applies a proposal: the window sends the change a person reviewed to `commands::change`.

use std::sync::Arc;

use palladium_assistant::{Assistant, Error, Settings, Status};
use palladium_host::{Call, Failure};
use serde_json::Value;
use tauri::State;
use tauri::ipc::Channel;

use crate::commands::{ask, run};

type Shared<'a> = State<'a, Arc<Assistant>>;

#[tauri::command]
pub async fn proposals() -> Result<Value, Failure> {
    ask(Call::Proposals).await
}

#[tauri::command]
pub async fn dismiss_proposal(id: String) -> Result<Value, Failure> {
    ask(Call::DismissProposal(id)).await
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
    run(move || {
        assistant
            .configure(&settings, key.as_deref())
            .map_err(explain)
    })
    .await
}

#[tauri::command]
pub async fn forget_assistant(assistant: Shared<'_>) -> Result<Status, Failure> {
    let assistant = Arc::clone(&assistant);
    run(move || assistant.forget().map_err(explain)).await
}

#[tauri::command]
pub async fn assistant_models(
    assistant: Shared<'_>,
    settings: Settings,
    key: Option<String>,
) -> Result<Vec<String>, Failure> {
    let assistant = Arc::clone(&assistant);
    run(move || assistant.models(&settings, key.as_deref()).map_err(explain)).await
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
        let run_tool = |name: &str, arguments: Value| {
            let name = name.to_owned();
            palladium_host::ask(Call::Tool { name, arguments }).map_err(|failure| failure.message)
        };
        let on_step = |step: &str| {
            if let Err(error) = steps.send(step.to_owned()) {
                tracing::warn!(error = %error, "dca.assistant.step-lost");
            }
        };
        assistant
            .ask(&question, &run_tool, &on_step)
            .map_err(explain)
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

fn explain(error: Error) -> Failure {
    Failure {
        is_cancelled: matches!(error, Error::Stopped),
        message: error.to_string(),
    }
}
