use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread::{JoinHandle, spawn};

use serde_json::{Value, json};

use super::*;
use crate::settings::is_loopback;

/// A provider that gives these answers in turn and returns what it was asked.
fn provider(answers: Vec<(u16, Value)>) -> (String, JoinHandle<Vec<(String, Value)>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = spawn(move || {
        answers
            .into_iter()
            .map(|(status, answer)| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    reader.read_line(&mut head).unwrap();
                }
                let head = head.to_lowercase();
                let length = head
                    .split_once("content-length: ")
                    .map_or(0, |(_, rest)| {
                        rest.lines().next().unwrap().parse().unwrap()
                    });
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let answer = answer.to_string();
                write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                    answer.len()
                )
                .unwrap();
                (head, serde_json::from_slice(&body).unwrap_or_default())
            })
            .collect()
    });
    (base, server)
}

fn converse(endpoint: &Endpoint, messages: &mut Vec<Value>) -> (Result<String, Error>, Vec<Call>) {
    let ran = RefCell::new(Vec::new());
    let result = Assistant::default().converse(endpoint, messages, "Hello", &|call| {
        ran.borrow_mut().push(call.clone());
        Outcome {
            text: "found".to_owned(),
            is_error: call.arguments.is_none(),
        }
    });
    (result, ran.into_inner())
}

#[test]
fn anthropic_runs_tools_and_returns_the_turn_unchanged() {
    let content = json!([
        {"type": "thinking", "thinking": "", "signature": "s"},
        {"type": "tool_use", "id": "a", "name": "list_apps", "input": {"search": "x"}},
        {"type": "tool_use", "id": "b", "name": "list_rule_sets", "input": {}},
    ]);
    let (base, server) = provider(vec![
        (200, json!({"stop_reason": "tool_use", "content": content})),
        (
            200,
            json!({"stop_reason": "end_turn", "content": [{"type": "text", "text": "Done"}]}),
        ),
    ]);
    let mut messages = Vec::new();
    let (result, ran) = converse(&Endpoint::anthropic_at(base), &mut messages);
    assert_eq!(result.unwrap(), "Done");
    assert_eq!(ran.len(), 2);
    let asked = server.join().unwrap();
    let (head, first) = &asked[0];
    assert!(head.starts_with("post /v1/messages "));
    assert!(head.contains("x-api-key: secret"));
    assert_eq!(first["fallbacks"], "default");
    assert_eq!(first["tools"].as_array().unwrap().len(), tools().len());
    let second = &asked[1].1["messages"];
    assert_eq!(second[1]["content"], content);
    assert_eq!(second[2]["content"].as_array().unwrap().len(), 2);
    assert_eq!(second[2]["content"][1]["tool_use_id"], "b");
    assert_eq!(messages.len(), 4);
}

#[test]
fn chat_completions_run_tools_and_report_broken_arguments() {
    let call = json!({"role": "assistant", "content": null, "tool_calls": [
        {"id": "a", "type": "function", "function": {"name": "list_apps", "arguments": "{"}},
    ]});
    let (base, server) = provider(vec![
        (
            200,
            json!({"choices": [{"finish_reason": "tool_calls", "message": call}]}),
        ),
        (
            200,
            json!({"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "Done"}}]}),
        ),
    ]);
    let (result, ran) = converse(&Endpoint::openai_at(base), &mut Vec::new());
    assert_eq!(result.unwrap(), "Done");
    assert_eq!(ran[0].arguments, None);
    let asked = server.join().unwrap();
    assert!(asked[0].0.contains("authorization: bearer secret"));
    let messages = &asked[1].1["messages"];
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[2], call);
    assert_eq!(messages[3]["tool_call_id"], "a");
}

#[test]
fn failures_are_explained_and_redirects_are_not_followed() {
    let (base, server) = provider(vec![
        (401, json!({})),
        (429, json!({})),
        (404, json!({"error": {"message": "no such\nmodel"}})),
        (307, json!({})),
        (200, json!({"stop_reason": "refusal", "content": []})),
        (200, json!({"stop_reason": "max_tokens", "content": []})),
    ]);
    let endpoint = Endpoint::anthropic_at(base);
    let fail = || converse(&endpoint, &mut Vec::new()).0.unwrap_err();
    assert!(matches!(fail(), Error::Key));
    assert!(matches!(fail(), Error::Limited));
    assert_eq!(
        fail().to_string(),
        "The provider answered with an error (HTTP 404). no suchmodel"
    );
    assert!(matches!(fail(), Error::Refused { status: 307, .. }));
    assert!(matches!(fail(), Error::Declined));
    assert!(matches!(fail(), Error::CutOff));
    server.join().unwrap();
}

#[test]
fn lists_models() {
    let (base, server) = provider(vec![(
        200,
        json!({"data": [{"id": "models/b"}, {"id": "a"}]}),
    )]);
    assert_eq!(Endpoint::openai_at(base).models().unwrap(), ["a", "b"]);
    assert!(server.join().unwrap()[0].0.starts_with("get /v1/models "));
}

#[test]
fn keys_only_travel_encrypted_or_on_this_machine() {
    let base = |provider, address: Option<&str>| {
        Settings {
            provider,
            model: "m".to_owned(),
            address: address.map(str::to_owned),
        }
        .base()
    };
    for good in [
        "https://ai.example.com/v1/",
        "http://localhost:1234/v1",
        "http://[::1]:1/v1",
    ] {
        assert_eq!(
            base(Provider::Custom, Some(good)).unwrap(),
            good.trim_end_matches('/')
        );
    }
    for bad in [
        "http://192.168.1.4/v1",
        "http://localhost.example.com/v1",
        "https://user:pass@example.com/v1",
        "file:///etc/passwd",
        "example.com",
        "",
    ] {
        assert!(base(Provider::Custom, Some(bad)).is_err(), "{bad}");
    }
    assert!(is_loopback("http://[::1]:1/v1") && is_loopback("http://localhost:11434/v1"));
    assert!(!is_loopback("https://ai.example.com/v1"));
    // Only a person's own server can move.
    assert_eq!(
        base(Provider::Anthropic, Some("https://example.com")).unwrap(),
        "https://api.anthropic.com/v1"
    );
}
