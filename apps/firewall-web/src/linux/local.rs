use std::io;
use std::time::Duration;

use palladium_firewall::contract::{MAX_REQUEST, v2};
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

const SOCKET: &str = "/run/palladium/firewall.sock";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    ok: bool,
    result: Option<Value>,
    error: Option<v2::Error>,
}

pub enum Failure {
    Disconnected,
    Denied(v2::Error),
}

pub async fn call(session: Option<&str>, operation: v2::Operation) -> Result<Value, Failure> {
    let result = timeout(Duration::from_secs(8), exchange(session, operation))
        .await
        .map_err(|_| Failure::Disconnected)?
        .map_err(|_| Failure::Disconnected)?;
    match result {
        Reply {
            ok: true,
            result: Some(value),
            error: None,
        } => Ok(value),
        Reply {
            ok: false,
            result: None,
            error: Some(error),
        } => Err(Failure::Denied(error)),
        _ => Err(Failure::Disconnected),
    }
}

async fn exchange(session: Option<&str>, operation: v2::Operation) -> io::Result<Reply> {
    let mut stream = UnixStream::connect(SOCKET).await?;
    if stream.peer_cred()?.uid() != 0 {
        return Err(io::Error::other("Local firewall socket owner changed."));
    }
    let mut request = v2::Request::from(operation);
    request.session = session.map(str::to_owned);
    let mut bytes = serde_json::to_vec(&request)?;
    if bytes.len() as u64 >= MAX_REQUEST {
        return Err(io::Error::other("Request is too large."));
    }
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    let mut response = Vec::new();
    BufReader::new(stream)
        .take(MAX_REQUEST + 1)
        .read_until(b'\n', &mut response)
        .await?;
    if response.len() as u64 > MAX_REQUEST || response.last() != Some(&b'\n') {
        return Err(io::Error::other("Invalid firewall response."));
    }
    Ok(serde_json::from_slice(&response)?)
}
