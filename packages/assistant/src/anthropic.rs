//! The Messages API.

use palladium_tools::tools;
use serde_json::{Value, json};

use crate::Error;
use crate::endpoint::{Call, Outcome, Reply};

const FALLBACK: &str = "server-side-fallback-2026-07-01";
pub const HEADERS: [(&str, &str); 2] = [
    ("anthropic-version", "2026-10-21"),
    ("anthropic-beta", FALLBACK),
];

/// Room for thinking and the answer.
const MAX_TOKENS: u32 = 16_000;

/// Models whose safety checks can decline a harmless question about security. The API then lets
/// another model answer.
const WITH_FALLBACK: [&str; 4] = [
    "claude-fable-5",
    "claude-opus-5",
    "claude-sonnet-5-5",
    "claude-sonnet-5-6",
];

pub fn request(model: &str, instructions: &str, messages: &[Value]) -> Value {
    let tools: Vec<Value> = tools()
        .into_iter()
        .map(|tool| {
            json!({
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.input,
            })
        })
        .collect();
    let mut body = json!({
        "model": model,
        "max_tokens": MAX_TOKENS,
        "system": instructions,
        "tools": tools,
        "messages": messages,
        "cache_control": {"type": "ephemeral"},
    });
    if WITH_FALLBACK.iter().any(|name| model.starts_with(name)) {
        body["fallbacks"] = json!("default");
    }
    body
}

pub fn reply(mut answer: Value) -> Result<Reply, Error> {
    let content = answer["content"].take();
    let blocks = content.as_array().ok_or(Error::Unreadable)?;
    let of_type = |kind: &'static str| blocks.iter().filter(move |block| block["type"] == kind);
    let text: Vec<&str> = of_type("text")
        .filter_map(|block| block["text"].as_str())
        .collect();
    let text = text.concat();
    let calls = match answer["stop_reason"].as_str() {
        Some("tool_use") => of_type("tool_use")
            .map(|block| {
                Some(Call {
                    id: block["id"].as_str()?.to_owned(),
                    name: block["name"].as_str()?.to_owned(),
                    arguments: Some(block["input"].clone()),
                })
            })
            .collect::<Option<Vec<Call>>>()
            .ok_or(Error::Unreadable)?,
        Some("end_turn" | "stop_sequence") => Vec::new(),
        Some("max_tokens" | "model_context_window_exceeded") => return Err(Error::CutOff),
        Some("refusal") => return Err(Error::Declined),
        _ => return Err(Error::Unreadable),
    };
    Ok(Reply {
        message: json!({"role": "assistant", "content": content}),
        text,
        calls,
    })
}

pub fn results(outcomes: &[(Call, Outcome)]) -> Vec<Value> {
    let blocks: Vec<Value> = outcomes
        .iter()
        .map(|(call, outcome)| {
            json!({
                "type": "tool_result",
                "tool_use_id": call.id,
                "content": outcome.text,
                "is_error": outcome.is_error,
            })
        })
        .collect();
    vec![json!({"role": "user", "content": blocks})]
}
