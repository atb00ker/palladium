//! MCP's JSON-RPC messages, without the transport.

use palladium_domain::display::one_line;
use palladium_native::System;
use serde_json::{Value, json};

use crate::proposals::Proposals;
use crate::{INSTRUCTIONS, Output, call, tools};

/// Protocol versions the server speaks, newest first.
const VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const NO_METHOD: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// Leaves room for the words after it.
const NAME_LENGTH: usize = 45;

/// One MCP connection.
pub struct Server {
    system: System,
    proposals: Proposals,
    client: String,
}

impl Server {
    pub fn new(system: System, proposals: Proposals) -> Self {
        Self {
            system,
            proposals,
            client: "An MCP client".to_owned(),
        }
    }

    /// Answers one message. Nothing for notifications.
    pub fn answer(&mut self, message: &str) -> Option<Value> {
        let Ok(message) = serde_json::from_str::<Value>(message) else {
            return Some(failure(
                &Value::Null,
                PARSE_ERROR,
                "This is not valid JSON.",
            ));
        };
        let Some(method) = message["method"].as_str() else {
            return Some(failure(
                &Value::Null,
                INVALID_REQUEST,
                "This is not a JSON-RPC request.",
            ));
        };
        let id = message.get("id")?;
        let params = &message["params"];
        Some(match method {
            "initialize" => success(id, self.initialize(params)),
            "ping" => success(id, json!({})),
            "tools/list" => success(id, list()),
            "tools/call" => self.call(id, params),
            _ => failure(id, NO_METHOD, "Unknown method."),
        })
    }

    fn initialize(&mut self, params: &Value) -> Value {
        let client = &params["clientInfo"];
        if let Some(name) = client["title"].as_str().or(client["name"].as_str()) {
            // Says where it came from, because a client can call itself anything.
            self.client = format!("{} over MCP", one_line(name, NAME_LENGTH));
        }
        let version = params["protocolVersion"]
            .as_str()
            .filter(|version| VERSIONS.contains(version))
            .unwrap_or(VERSIONS[0]);
        json!({
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {
                "name": "palladium",
                "title": "Palladium",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "instructions": INSTRUCTIONS,
        })
    }

    fn call(&self, id: &Value, params: &Value) -> Value {
        let name = params["name"].as_str().unwrap_or_default();
        let arguments = params["arguments"].clone();
        match call(&self.system, &self.proposals, &self.client, name, arguments) {
            None => failure(id, INVALID_PARAMS, "Unknown tool."),
            Some(Ok(Output(value))) => success(
                id,
                json!({
                    "content": [{"type": "text", "text": value.to_string()}],
                    "structuredContent": value,
                    "isError": false,
                }),
            ),
            Some(Err(error)) => success(
                id,
                json!({
                    "content": [{"type": "text", "text": error.to_string()}],
                    "isError": true,
                }),
            ),
        }
    }
}

fn list() -> Value {
    let tools: Vec<Value> = tools()
        .into_iter()
        .map(|tool| {
            json!({
                "name": tool.name,
                "title": tool.title,
                "description": tool.description,
                "inputSchema": tool.input,
                // A proposal changes nothing by itself.
                "annotations": {
                    "readOnlyHint": tool.is_read_only,
                    "destructiveHint": false,
                    "openWorldHint": false,
                },
            })
        })
        .collect();
    json!({ "tools": tools })
}

fn success(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn failure(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}
