//! The Chat Completions API, which most other providers and local servers speak too.

use palladium_tools::tools;
use serde_json::{Value, json};

use crate::Error;
use crate::endpoint::{Call, Outcome, Reply};

pub fn request(model: &str, instructions: &str, messages: &[Value]) -> Value {
    let tools: Vec<Value> = tools()
        .into_iter()
        .map(|tool| {
            json!({
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.input,
                },
            })
        })
        .collect();
    let mut all = vec![json!({"role": "system", "content": instructions})];
    all.extend_from_slice(messages);
    json!({"model": model, "messages": all, "tools": tools})
}

pub fn reply(mut answer: Value) -> Result<Reply, Error> {
    let choice = answer["choices"]
        .get_mut(0)
        .ok_or(Error::Unreadable)?
        .take();
    match choice["finish_reason"].as_str() {
        Some("length") => return Err(Error::CutOff),
        Some("content_filter") => return Err(Error::Declined),
        _ => {}
    }
    let message = choice["message"].clone();
    if !message.is_object() {
        return Err(Error::Unreadable);
    }
    if message["refusal"].is_string() {
        return Err(Error::Declined);
    }
    let calls = message["tool_calls"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|call| {
            let function = &call["function"];
            let arguments = function["arguments"].as_str()?;
            Some(Call {
                id: call["id"].as_str()?.to_owned(),
                name: function["name"].as_str()?.to_owned(),
                arguments: if arguments.is_empty() {
                    Some(json!({}))
                } else {
                    serde_json::from_str(arguments).ok()
                },
            })
        })
        .collect::<Option<Vec<Call>>>()
        .ok_or(Error::Unreadable)?;
    Ok(Reply {
        text: message["content"].as_str().unwrap_or_default().to_owned(),
        calls,
        message,
    })
}

pub fn results(outcomes: &[(Call, Outcome)]) -> Vec<Value> {
    outcomes
        .iter()
        .map(|(call, outcome)| {
            json!({"role": "tool", "tool_call_id": call.id, "content": outcome.text})
        })
        .collect()
}
