//! The only metadata mutation. There is no retry or caller-selected URI or JSON.
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, StatusCode, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use palladium_firewall_inventory::{PODMAN_FIXTURE_COMMAND, PodmanSetup, config::full_id};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::UnixStream;
use tokio::task::JoinSet;

use crate::linux::Error;
use crate::linux::managed::require;

pub(super) const ROUTE: &str = "/v5.4.2/libpod/containers/create";
pub(super) const NAME: &str = "pd137-native-create-only";

pub(super) struct Payload(Vec<u8>);

impl Payload {
    pub(super) fn new(
        profile: &PodmanSetup,
        label: &str,
        reservation: Option<&str>,
    ) -> Result<Self, Error> {
        let private = json!({"nsmode":"private"});
        let network = reservation.map_or_else(
            || json!({"nsmode":"pasta"}),
            |path| json!({"nsmode":"path","value":path}),
        );
        let value = json!({
            "labels":{"org.palladium.fixture.inventory":label},
            "image":profile.image_id, "name":NAME, "command":PODMAN_FIXTURE_COMMAND,
            "netns":network,"cgroup_parent":profile.slice,
            "cgroups_mode":"no-conmon","cap_drop":["ALL"],"privileged":false,
            "no_new_privileges":true,"restart_policy":"no","remove":false,
            "publish_image_ports":false,"image_volume_mode":"ignore",
            "pidns":private,"ipcns":private,"utsns":private,"cgroupns":private,
        });
        let bytes = serde_json::to_vec(&value).map_err(|_| Error::Approval)?;
        require(bytes.len() <= 2048)?;
        Ok(Self(bytes))
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }

    pub(super) async fn send(
        self,
        stream: UnixStream,
        verify: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Receipt, Error> {
        let (mut client, connection) = http1::Builder::new()
            .max_headers(64)
            .max_buf_size(32768)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Error::Peer)?;
        let mut driver = JoinSet::new();
        driver.spawn(connection);
        let request = Request::post(ROUTE)
            .header("Host", "localhost")
            .header("Connection", "close")
            .header("Content-Type", "application/json")
            .header("Content-Length", self.0.len())
            .body(Full::new(Bytes::from(self.0)))
            .map_err(|_| Error::Approval)?;
        verify()?;
        let reply = client
            .send_request(request)
            .await
            .map_err(|_| Error::Peer)?;
        let exact = |key: &str, value: &str| {
            reply
                .headers()
                .get_all(key)
                .iter()
                .map(|v| v.as_bytes())
                .eq([value.as_bytes()])
        };
        require(
            reply.status() == StatusCode::CREATED
                && exact("libpod-api-version", "5.4.2")
                && exact("server", "Libpod/5.4.2 (linux)"),
        )?;
        let bytes = Limited::new(reply.into_body(), 1024)
            .collect()
            .await
            .map_err(|_| Error::Peer)?
            .to_bytes();
        Receipt::decode(&bytes)
    }
}

pub(super) struct Receipt {
    pub(super) id: String,
    pub(super) digest: [u8; 32],
}

impl Receipt {
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "PascalCase")]
        struct Response {
            id: String,
            warnings: [(); 0],
        }
        require(
            bytes.len() <= 1024 && bytes.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{'),
        )?;
        let Response { id, warnings: [] } =
            serde_json::from_slice(bytes).map_err(|_| Error::Peer)?;
        require(full_id(&id))?;
        Ok(Self {
            id,
            digest: Sha256::digest(bytes).into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_complete_unambiguous_receipt() {
        let id = "b".repeat(64);
        let exact = json!({"Id":id,"Warnings":[]}).to_string();
        assert_eq!(Receipt::decode(exact.as_bytes()).unwrap().id, id);
        for bad in [
            exact.replacen('{', r#"{"Warnings":[],"#, 1),
            exact.replacen('{', r#"{"extra":true,"#, 1),
            json!([id, []]).to_string(),
            json!({"Id":id}).to_string(),
            json!({"Id":id,"Warnings":null}).to_string(),
            json!({"Id":id,"Warnings":["warn"]}).to_string(),
            json!({"Id":id[..12].to_string(),"Warnings":[]}).to_string(),
            format!("{exact}{}", " ".repeat(1024)),
        ] {
            assert!(Receipt::decode(bad.as_bytes()).is_err());
        }
    }
}

#[cfg(test)]
mod transport {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream as Socket;
    use std::time::Duration;

    fn exchange(approved: bool, response: &str) -> Result<Receipt, Error> {
        let (client, server) = Socket::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let response = response.to_owned();
        let profile = PodmanSetup {
            uid: 1141,
            gid: 1141,
            pid: 100,
            socket: (1, 2, 3, 4),
            parent: [5, 6],
            instance: "owner".into(),
            image_id: "a".repeat(64),
            home: "/home/owner".into(),
            slice: format!("palladium{}.slice", "b".repeat(32)),
        };
        let payload = Payload::new(&profile, &"b".repeat(32), None).unwrap();
        let expected = payload.0.clone();
        let worker = std::thread::spawn(move || {
            let mut reader = BufReader::new(server);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if !approved {
                assert!(line.is_empty());
                return;
            }
            assert_eq!(line, "POST /v5.4.2/libpod/containers/create HTTP/1.1\r\n");
            let mut length = None;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                    assert!(
                        length
                            .replace(size.trim().parse::<usize>().unwrap())
                            .is_none()
                    );
                }
            }
            assert_eq!(length, Some(expected.len()));
            let mut body = vec![0; expected.len()];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(expected, body);
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["cgroups_mode"], "no-conmon");
            assert_eq!(value["cap_drop"], json!(["ALL"]));
            assert_eq!(value["privileged"], false);
            assert_eq!(value["no_new_privileges"], true);
            assert_eq!(value["command"], json!(PODMAN_FIXTURE_COMMAND));
            assert_eq!(value["netns"], json!({"nsmode":"pasta"}));
            assert_eq!(value["restart_policy"], "no");
            assert!(reader.buffer().is_empty());
            if !response.is_empty() {
                reader.get_mut().write_all(response.as_bytes()).unwrap();
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(4),
                payload.send(UnixStream::from_std(client).unwrap(), || require(approved)),
            )
            .await
            .unwrap()
        });
        drop(runtime);
        worker.join().unwrap();
        result
    }

    #[test]
    fn terminal_refusal_before_send_and_after_lost_or_wrong_reply() {
        let body = json!({"Id":"a".repeat(64),"Warnings":[]}).to_string();
        let exact = format!(
            "HTTP/1.1 201 Created\r\nServer: Libpod/5.4.2 (linux)\r\nLibpod-API-Version: 5.4.2\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        assert!(exchange(false, &exact).is_err());
        assert!(exchange(true, "").is_err());
        assert!(
            exchange(
                true,
                &exact.replace("201 Created", "307 Temporary Redirect")
            )
            .is_err()
        );
        assert!(exchange(true, &exact.replace("5.4.2", "5.4.3")).is_err());
        assert!(
            exchange(
                true,
                &exact.replace(
                    "Content-Length:",
                    "Libpod-API-Version: 5.4.2\r\nContent-Length:"
                )
            )
            .is_err()
        );
        assert!(exchange(true, &exact[..exact.len() - 1]).is_err());
        assert!(
            exchange(
                true,
                &exact
                    .replace(&body, &"x".repeat(1025))
                    .replace(&format!("Length: {}", body.len()), "Length: 1025")
            )
            .is_err()
        );
        assert_eq!(exchange(true, &exact).unwrap().id, "a".repeat(64));
    }
}
