//! The authenticated local firewall stream.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

pub use palladium_firewall::contract::{Changed, Damage, Request, Response, Status};
use palladium_firewall::contract::{MAX_REQUEST, v2};

pub enum Incoming {
    Legacy(Request),
    Versioned(Result<v2::Request, serde_json::Error>),
}

fn decode(line: &str) -> Result<Incoming, serde_json::Error> {
    let envelope: Value = serde_json::from_str(line)?;
    if envelope.get("version").is_some() {
        return Ok(Incoming::Versioned(serde_json::from_str(line)));
    }
    serde_json::from_str(line).map(Incoming::Legacy)
}

struct RequestReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for RequestReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "request timed out"));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buffer)
    }
}

pub fn read_request(stream: &UnixStream, timeout: Duration) -> io::Result<Incoming> {
    let reader = RequestReader {
        stream,
        deadline: Instant::now() + timeout,
    };
    let mut line = String::new();
    BufReader::new(reader.take(MAX_REQUEST + 1)).read_line(&mut line)?;
    if line.len() as u64 > MAX_REQUEST || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one complete request under 1 MiB",
        ));
    }
    decode(&line).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn write_response(mut stream: impl Write, response: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(response)?;
    line.push(b'\n');
    stream.write_all(&line)
}

pub fn write_versioned_response(
    mut stream: impl Write,
    response: &v2::Reply<Value>,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(response)?;
    line.push(b'\n');
    if line.len() as u64 > MAX_REQUEST {
        return write_response(
            stream,
            &v2::Reply::<Value>::failure(
                v2::ErrorCode::Unavailable,
                "The versioned firewall response exceeds 1 MiB.",
            ),
        );
    }
    stream.write_all(&line)
}

fn read_answer(stream: impl Read) -> Result<String, String> {
    let mut answer = String::new();
    BufReader::new(stream.take(MAX_REQUEST + 1))
        .read_line(&mut answer)
        .map_err(|error| error.to_string())?;
    if answer.len() as u64 > MAX_REQUEST || !answer.ends_with('\n') {
        return Err("The firewall service returned an incomplete or oversized response.".into());
    }
    Ok(answer)
}

/// Sends one request to the helper and returns its result.
pub fn call(mut stream: impl Read + Write, request: &impl Serialize) -> Result<Value, String> {
    write_response(&mut stream, request).map_err(|error| error.to_string())?;
    let answer = read_answer(stream)?;
    let response: Response = serde_json::from_str(&answer)
        .map_err(|_| "Palladium's service closed the connection".to_string())?;
    if response.ok {
        Ok(response.result.unwrap_or(Value::Null))
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "Palladium's service refused the request".into()))
    }
}

pub fn cli_request(input: impl Read) -> Result<v2::Request, String> {
    let mut message = Vec::new();
    input
        .take(MAX_REQUEST + 1)
        .read_to_end(&mut message)
        .map_err(|error| error.to_string())?;
    if message.len() as u64 > MAX_REQUEST {
        return Err("A local firewall request must be at most 1 MiB.".into());
    }
    serde_json::from_slice(&message)
        .map_err(|error| format!("Invalid version 2 firewall request: {error}"))
}

pub fn call_versioned(
    mut stream: impl Read + Write,
    request: &v2::Request,
    mut output: impl Write,
) -> Result<(), String> {
    write_response(&mut stream, request).map_err(|error| error.to_string())?;
    let answer = read_answer(stream)?;
    let response: Value = serde_json::from_str(&answer).map_err(|error| error.to_string())?;
    let ok = response["ok"]
        .as_bool()
        .ok_or("The firewall service did not return a versioned response.")?;
    output
        .write_all(answer.as_bytes())
        .map_err(|error| error.to_string())?;
    if ok {
        Ok(())
    } else {
        Err(response["error"]["message"]
            .as_str()
            .unwrap_or("The firewall service refused the request.")
            .to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palladium_firewall::rules::{AppRule, Mode};

    #[test]
    fn cli_accepts_only_typed_versioned_requests() {
        assert!(cli_request(br#"{"version":2,"op":"status"}"#.as_slice()).is_ok());
        assert!(cli_request(br#"{"op":"status"}"#.as_slice()).is_err());
        assert!(
            cli_request(br#"{"version":2,"op":"run","command":"example"}"#.as_slice()).is_err()
        );
    }

    #[test]
    fn versioned_envelopes_never_fall_back_to_legacy() {
        for value in ["null", "1", "3", r#""2""#] {
            let frame = format!(r#"{{"version":{value},"op":"status"}}"#);
            assert!(matches!(decode(&frame), Ok(Incoming::Versioned(Err(_)))));
        }
        assert!(matches!(
            decode(r#"{"version":2,"version":2,"op":"status"}"#),
            Ok(Incoming::Versioned(Err(_)))
        ));
        assert!(matches!(
            decode(r#"{"op":"status"}"#),
            Ok(Incoming::Legacy(Request::Status))
        ));
    }

    #[test]
    fn requests_round_trip() {
        let request = Request::Put {
            rule: AppRule {
                app: "firefox".into(),
                mode: Mode::Block,
                sites: vec![],
                networks: None,
                skip_exit: false,
            },
        };
        let text = serde_json::to_string(&request).expect("json");
        assert_eq!(
            text,
            r#"{"op":"put","rule":{"app":"firefox","mode":"block"}}"#
        );
        assert_eq!(
            serde_json::from_str::<Request>(&text).expect("request"),
            request
        );
        assert!(serde_json::from_str::<Request>(r#"{"op":"remove","app":"a","x":1}"#).is_err());
    }
}
