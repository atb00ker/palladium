//! The authenticated local firewall stream.

use std::io::{self, BufRead, BufReader, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use palladium_firewall::contract::MAX_REQUEST;
pub use palladium_firewall::contract::{Activity, Changed, Damage, Request, Response, Status};

/// Reads one request line, at most `MAX_REQUEST` bytes.
pub fn read_request<T: DeserializeOwned>(stream: impl Read) -> io::Result<T> {
    let mut line = String::new();
    BufReader::new(stream.take(MAX_REQUEST + 1)).read_line(&mut line)?;
    if line.len() as u64 > MAX_REQUEST || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one complete request under 1 MiB",
        ));
    }
    serde_json::from_str(&line).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn write_response(mut stream: impl Write, response: &Response) -> io::Result<()> {
    let mut line = serde_json::to_vec(response)?;
    line.push(b'\n');
    stream.write_all(&line)
}

/// Sends one request to the helper and returns its result.
pub fn call(mut stream: impl Read + Write, request: &impl Serialize) -> Result<Value, String> {
    let mut line = serde_json::to_vec(request).map_err(|error| error.to_string())?;
    line.push(b'\n');
    stream.write_all(&line).map_err(|error| error.to_string())?;
    let mut answer = String::new();
    BufReader::new(stream.take(MAX_REQUEST + 1))
        .read_line(&mut answer)
        .map_err(|error| error.to_string())?;
    if answer.len() as u64 > MAX_REQUEST || !answer.ends_with('\n') {
        return Err("The firewall service returned an incomplete or oversized response.".into());
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use palladium_firewall::rules::{AppRule, Mode};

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
