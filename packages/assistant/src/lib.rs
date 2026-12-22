//! The built-in assistant: a conversation with the person's own AI provider. The model gets the
//! tools of `palladium-tools`, so it can read rules and propose changes but never apply one. This
//! is the only crate that talks to a network, and only after a person set a provider up.

mod anthropic;
mod endpoint;
mod error;
mod keys;
mod openai;
mod settings;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use palladium_native::System;
use palladium_tools::proposals::Proposals;
use palladium_tools::{INSTRUCTIONS, Output, call, tools};
use serde::Serialize;
use serde_json::Value;

use crate::endpoint::{Call, Endpoint, Outcome, Reply};
pub use crate::error::Error;
use crate::keys::Keys;
pub use crate::settings::{Provider, Settings};

const SOURCE: &str = "Palladium Assistant";
const MAX_STEPS: usize = 16;
const STYLE: &str = "\n\nYou are the assistant inside the Palladium window. The person sees each \
proposal below the conversation, with buttons to apply or dismiss it, so do not repeat its rules. \
Answer in a few short sentences of plain text without Markdown. Help with this computer's app \
permissions only.";

/// What the window shows about the assistant. The key itself never goes back to it.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub settings: Option<Settings>,
    pub has_key: bool,
    /// Whether the key outlives this window.
    pub is_key_saved: bool,
}

#[derive(Default)]
pub struct Assistant {
    keys: Keys,
    /// The conversation in the words of its provider. Only its end ever changes, because providers
    /// check that earlier turns come back as they were.
    messages: Mutex<Vec<Value>>,
    is_stopped: AtomicBool,
}

impl Assistant {
    pub fn status(&self) -> Status {
        let settings = Settings::load();
        let key = settings.as_ref().map(|settings| self.keys.get(settings));
        Status {
            has_key: key.as_ref().is_some_and(|key| key.is_some()),
            is_key_saved: key.flatten().is_some_and(|key| key.is_saved),
            settings,
        }
    }

    /// Saves the provider, and the key unless it stays the same. Forgets the key of another
    /// address. Starts a new conversation.
    pub fn configure(&self, settings: &Settings, key: Option<&str>) -> Result<Status, Error> {
        settings.check()?;
        if let Some(key) = given(key) {
            self.keys.set(settings, key);
        }
        // Turning the assistant off later only knows the last address.
        if let Some(previous) = Settings::load()
            && previous.base()? != settings.base()?
        {
            self.keys.remove(&previous)?;
        }
        settings.save()?;
        self.reset();
        Ok(self.status())
    }

    /// Forgets the provider, its key and the conversation.
    pub fn forget(&self) -> Result<Status, Error> {
        if let Some(settings) = Settings::load() {
            self.keys.remove(&settings)?;
        }
        Settings::remove()?;
        self.reset();
        Ok(self.status())
    }

    /// The models a provider offers. Also shows whether the address and key work.
    pub fn models(&self, settings: &Settings, key: Option<&str>) -> Result<Vec<String>, Error> {
        let key = given(key)
            .map(str::to_owned)
            .or_else(|| Some(self.keys.get(settings)?.text));
        Endpoint::new(settings, key)?.models()
    }

    /// Answers `question`. `on_step` hears the title of each tool as it runs.
    pub fn ask(
        &self,
        system: &System,
        proposals: &Proposals,
        question: &str,
        on_step: &dyn Fn(&str),
    ) -> Result<String, Error> {
        let settings = Settings::load().ok_or(Error::NotConfigured)?;
        let key = self.keys.get(&settings).map(|key| key.text);
        let endpoint = Endpoint::new(&settings, key)?;
        let mut messages = self.conversation();
        let start = messages.len();
        self.is_stopped.store(false, Ordering::Relaxed);
        let run = |call: &Call| {
            if let Some(tool) = tools().into_iter().find(|tool| tool.name == call.name) {
                on_step(tool.title);
            }
            run_tool(system, proposals, call)
        };
        let result = self.converse(&endpoint, &mut messages, question, &run);
        if result.is_err() {
            // The person can ask again as if this question had never been sent.
            messages.truncate(start);
        }
        result
    }

    /// Stops after the request that is running now.
    pub fn stop(&self) {
        self.is_stopped.store(true, Ordering::Relaxed);
    }

    pub fn reset(&self) {
        self.conversation().clear();
    }

    fn converse(
        &self,
        endpoint: &Endpoint,
        messages: &mut Vec<Value>,
        question: &str,
        run: &dyn Fn(&Call) -> Outcome,
    ) -> Result<String, Error> {
        let instructions = format!("{INSTRUCTIONS}{STYLE}");
        messages.push(endpoint::question(question));
        for _ in 0..MAX_STEPS {
            if self.is_stopped.load(Ordering::Relaxed) {
                return Err(Error::Stopped);
            }
            let Reply {
                message,
                text,
                calls,
            } = endpoint.send(&instructions, messages)?;
            if self.is_stopped.load(Ordering::Relaxed) {
                return Err(Error::Stopped);
            }
            messages.push(message);
            if calls.is_empty() {
                return Ok(text);
            }
            let outcomes: Vec<(Call, Outcome)> = calls
                .into_iter()
                .map(|call| {
                    let outcome = run(&call);
                    (call, outcome)
                })
                .collect();
            messages.extend(endpoint.results(&outcomes));
        }
        Err(Error::TooManySteps)
    }

    fn conversation(&self) -> MutexGuard<'_, Vec<Value>> {
        self.messages.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn given(key: Option<&str>) -> Option<&str> {
    key.map(str::trim).filter(|key| !key.is_empty())
}

fn run_tool(system: &System, proposals: &Proposals, request: &Call) -> Outcome {
    let refuse = |text: String| Outcome {
        text,
        is_error: true,
    };
    let Some(arguments) = request.arguments.clone() else {
        return refuse("The arguments are not valid JSON.".to_owned());
    };
    match call(system, proposals, SOURCE, &request.name, arguments) {
        Some(Ok(Output(value))) => Outcome {
            text: value.to_string(),
            is_error: false,
        },
        Some(Err(error)) => refuse(error.to_string()),
        None => refuse("There is no such tool.".to_owned()),
    }
}

#[cfg(test)]
mod tests;
