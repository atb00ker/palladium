//! Read-only repository evidence for one container on a configured engine.
use std::io::{self, Write};
use std::net::Ipv6Addr;
use std::path::Path;

use palladium_firewall_inventory::{MAX_INSPECT_BYTES, SNAPSHOT_LIMIT, select};
use serde::Deserialize;
use serde_json::json;
use tokio::time::timeout;

use crate::inventory::config::{Config, Instance, Runtime, full_id, identifier};
use crate::inventory::endpoint::Endpoint;
use crate::inventory::runtime::{api, verify_engine};
use crate::inventory::{CONFIG, Scope};

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
struct ContainerImage {
    id: String,
    image: String,
    config: LaunchReference,
}

#[derive(Deserialize, PartialEq, Eq)]
struct LaunchReference {
    #[serde(rename = "Image")]
    image: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Image {
    id: String,
    repo_digests: Option<Vec<String>>,
}

struct Named<'a> {
    repository: String,
    digest: Option<&'a str>,
}

fn image_id(value: &str) -> Option<&str> {
    let id = value.strip_prefix("sha256:").unwrap_or(value);
    full_id(id).then_some(id)
}

fn repository_component(mut part: &str) -> bool {
    loop {
        let rest = part
            .trim_start_matches(|byte: char| byte.is_ascii_lowercase() || byte.is_ascii_digit());
        if rest.len() == part.len() {
            return false;
        }
        if rest.is_empty() {
            return true;
        }
        part = match rest.as_bytes()[0] {
            b'.' => &rest[1..],
            b'_' => rest.strip_prefix("__").unwrap_or(&rest[1..]),
            b'-' => rest.trim_start_matches('-'),
            _ => return false,
        };
    }
}

fn registry(value: &str) -> Option<String> {
    let (host, port) = if let Some(address) = value.strip_prefix('[') {
        let (address, port) = address.split_once(']')?;
        let host = format!("[{}]", address.parse::<Ipv6Addr>().ok()?);
        let port = if port.is_empty() {
            None
        } else {
            Some(port.strip_prefix(':')?)
        };
        (host, port)
    } else {
        let (host, port) = value
            .split_once(':')
            .map_or((value, None), |(host, port)| (host, Some(port)));
        if !host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }) {
            return None;
        }
        (host.to_ascii_lowercase(), port)
    };
    if let Some(port) = port {
        if !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let port = port.parse::<u16>().ok().filter(|port| *port > 0)?;
        return Some(format!("{host}:{port}"));
    }
    Some(if host == "index.docker.io" {
        "docker.io".into()
    } else {
        host
    })
}

fn named(value: &str, docker_default: bool) -> Option<Named<'_>> {
    if value.len() > 512 || image_id(value).is_some() || value.starts_with("sha256:") {
        return None;
    }
    let (name, digest) = if let Some((name, digest)) = value.split_once('@') {
        full_id(digest.strip_prefix("sha256:")?).then_some((name, Some(digest)))?
    } else {
        (value, None)
    };
    let tail = name.rsplit('/').next()?;
    let name = if let Some((_, tag)) = tail.split_once(':') {
        if !(1..=128).contains(&tag.len())
            || !tag.bytes().next()?.is_ascii_alphanumeric() && !tag.starts_with('_')
            || !tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        {
            return None;
        }
        name.strip_suffix(tag)?.strip_suffix(':')?
    } else {
        name
    };
    let explicit = name.split_once('/').filter(|(host, _)| {
        host.contains('.') || host.contains(':') || host.eq_ignore_ascii_case("localhost")
    });
    let (host, path) = match explicit {
        Some((host, path)) => (registry(host)?, path),
        None if docker_default => ("docker.io".into(), name),
        None => return None,
    };
    if !path.split('/').all(repository_component) {
        return None;
    }
    let repository = if host == "docker.io" && !path.contains('/') {
        format!("{host}/library/{path}")
    } else {
        format!("{host}/{path}")
    };
    Some(Named { repository, digest })
}

fn resolve(runtime: Runtime, container: &ContainerImage, image: &Image) -> Option<String> {
    if image_id(&container.image)? != image_id(&image.id)? {
        return None;
    }
    let reference = named(&container.config.image, runtime == Runtime::Docker)?;
    let confirmed = image.repo_digests.as_ref()?.iter().any(|entry| {
        named(entry, runtime == Runtime::Docker).is_some_and(|evidence| {
            evidence.repository == reference.repository
                && evidence.digest.is_some()
                && reference
                    .digest
                    .is_none_or(|expected| evidence.digest == Some(expected))
        })
    });
    confirmed.then_some(reference.repository)
}

async fn inspect(instance: &Instance, container: &str) -> io::Result<String> {
    let endpoint = Endpoint::pin(instance)?;
    let scope = if instance.owner_uid == 0 {
        Scope::Rootful(instance.runtime)
    } else {
        Scope::Rootless(instance.runtime, instance.owner_uid)
    };
    let socket = endpoint.identity_for(scope)?;
    verify_engine(&endpoint, instance.runtime, scope).await?;
    let base = api(instance.runtime);
    let path = format!("{base}/containers/{container}/json");
    let before: ContainerImage =
        serde_json::from_slice(&endpoint.get(&path, MAX_INSPECT_BYTES).await?)?;
    if before.id != container {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let id = image_id(&before.image).ok_or(io::ErrorKind::InvalidData)?;
    let path_to_image = format!("{base}/images/sha256:{id}/json");
    let image: Image =
        serde_json::from_slice(&endpoint.get(&path_to_image, MAX_INSPECT_BYTES).await?)?;
    let repository = resolve(instance.runtime, &before, &image).ok_or(io::ErrorKind::NotFound)?;
    let after: ContainerImage =
        serde_json::from_slice(&endpoint.get(&path, MAX_INSPECT_BYTES).await?)?;
    let current_image: Image =
        serde_json::from_slice(&endpoint.get(&path_to_image, MAX_INSPECT_BYTES).await?)?;
    if before != after
        || resolve(instance.runtime, &after, &current_image).as_deref() != Some(&repository)
        || Endpoint::pin(instance)?.identity_for(scope)? != socket
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(repository)
}

pub(in crate::inventory) async fn report(instance: &str, container: &str) -> io::Result<()> {
    if !identifier(instance) || !full_id(container) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let configured = || {
        select(
            Config::read(Path::new(CONFIG))?,
            Scope::Configured,
            instance,
        )
    };
    let approved = configured()?;
    let repository = timeout(SNAPSHOT_LIMIT, inspect(&approved, container))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    if !approved.same_configuration(&configured()?) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &json!({"image_repository": repository}))?;
    writeln!(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve_example(
        runtime: Runtime,
        reference: &str,
        metadata_id: &str,
        digests: &[String],
    ) -> Option<String> {
        let container: ContainerImage = serde_json::from_value(json!({
            "Id": "b".repeat(64),
            "Image": format!("sha256:{}", "c".repeat(64)),
            "Config": {"Image": reference}
        }))
        .unwrap();
        let image: Image =
            serde_json::from_value(json!({"Id": metadata_id, "RepoDigests": digests})).unwrap();
        resolve(runtime, &container, &image)
    }

    #[test]
    fn tags_and_manifest_digests_match_the_same_repository() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let digests = vec![format!("docker.io/atb00ker/palladium@{digest}")];
        let expected = Some("docker.io/atb00ker/palladium".into());
        for (runtime, reference) in [
            (Runtime::Docker, "atb00ker/palladium:v1".to_owned()),
            (
                Runtime::Podman,
                "docker.io/atb00ker/palladium:v2".to_owned(),
            ),
            (
                Runtime::Docker,
                format!("index.docker.io/atb00ker/palladium@{digest}"),
            ),
            (
                Runtime::Podman,
                format!("docker.io/atb00ker/palladium:v2@{digest}"),
            ),
        ] {
            assert_eq!(
                resolve_example(runtime, &reference, &"c".repeat(64), &digests),
                expected
            );
        }
    }

    #[test]
    fn does_not_accept_local_aliases_wrong_content_or_unresolved_short_names() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let digests = vec![format!("docker.io/atb00ker/palladium@{digest}")];
        let content = "c".repeat(64);
        for reference in [
            "registry.example/atb00ker/palladium:latest".into(),
            "localhost/atb00ker/palladium".into(),
            "Atb00ker/palladium".into(),
            "docker.io/atb00ker/../palladium".into(),
            "docker.io/atb00ker/palladium:".into(),
            format!("docker.io/atb00ker/palladium@sha256:{}", "b".repeat(64)),
            format!("sha256:{content}"),
        ] {
            assert_eq!(
                resolve_example(Runtime::Docker, &reference, &content, &digests),
                None
            );
        }
        assert_eq!(
            resolve_example(Runtime::Podman, "atb00ker/palladium", &content, &digests),
            None
        );
        assert_eq!(
            resolve_example(
                Runtime::Docker,
                "atb00ker/palladium",
                &"d".repeat(64),
                &digests
            ),
            None
        );
        assert_eq!(
            resolve_example(Runtime::Docker, "atb00ker/palladium", &content, &[]),
            None
        );
    }

    #[test]
    fn canonicalizes_the_registry_port_and_official_docker_paths() {
        let cases = [
            ("alpine:edge", true, "docker.io/library/alpine"),
            ("DOCKER.IO/alpine", false, "docker.io/library/alpine"),
            (
                "registry.example:5000/team/build--tool:v4",
                false,
                "registry.example:5000/team/build--tool",
            ),
            (
                "[fd00:0::1]:5000/team/build_tool:v4",
                false,
                "[fd00::1]:5000/team/build_tool",
            ),
        ];
        for (name, docker_default, repository) in cases {
            assert_eq!(named(name, docker_default).unwrap().repository, repository);
        }
    }

    #[test]
    fn reads_only_the_exact_container_and_immutable_image_and_refuses_a_changed_reference() {
        use crate::inventory::tests::{mock_config, serve_checked};

        let container = "b".repeat(64);
        let id = format!("sha256:{}", "c".repeat(64));
        let image = json!({
            "Id": id,
            "RepoDigests": [format!("docker.io/atb00ker/palladium@sha256:{}", "a".repeat(64))]
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (kind, engine, name, changed) in [
            (Runtime::Docker, "Engine", "atb00ker/palladium:v1", false),
            (
                Runtime::Podman,
                "Podman Engine",
                "docker.io/atb00ker/palladium:v2",
                false,
            ),
            (
                Runtime::Podman,
                "Podman Engine",
                "docker.io/atb00ker/palladium:v2",
                true,
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let socket = temp.path().join("engine");
            let bid = format!("{}/containers/{container}/json", api(kind));
            let iid = format!("{}/images/{id}/json", api(kind));
            let first = json!({"Id":container,"Image":id,"Config":{"Image":name}});
            let mut last = first.clone();
            if changed {
                last["Config"]["Image"] = json!("docker.io/atb00ker/palladium:v3");
            }
            let server = serve_checked(
                &socket,
                vec![
                    (
                        "/version".into(),
                        json!({"Components":[{"Name":engine}]}).to_string(),
                    ),
                    (bid.clone(), first.to_string()),
                    (iid.clone(), image.to_string()),
                    (bid, last.to_string()),
                    (iid, image.to_string()),
                ],
                || {},
            );
            let config = mock_config(&socket, kind);
            let result = runtime.block_on(inspect(&config.instances[0], &container));
            server.join().unwrap();
            if changed {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            } else {
                assert_eq!(result.unwrap(), "docker.io/atb00ker/palladium");
            }
        }
    }
}
