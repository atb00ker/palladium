//! Verify a single OCI image at its explicit HTTPS origin.
use std::fmt::Write;
use std::time::{Duration, Instant};

use palladium_firewall::image_repository::ImageRepository;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ureq::http::StatusCode;
use ureq::tls::{PemItem, RootCerts, TlsConfig, TlsProvider, parse_pem};

use crate::linux::{Error, full_id};

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const MAX_DOCUMENT: u64 = 1024 * 1024;
const MAX_LAYERS: u64 = 64 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    urls: Option<Vec<String>>,
}

impl Descriptor {
    fn external(&self) -> bool {
        self.urls.is_some()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u8,
    media_type: String,
    config: Descriptor,
    layers: Vec<Descriptor>,
    subject: Option<Descriptor>,
    artifact_type: Option<String>,
}

#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
}

fn sha256(value: &str) -> Option<&str> {
    value.strip_prefix("sha256:").filter(|value| full_id(value))
}

fn verified(bytes: &[u8], expected: &str) -> bool {
    sha256(expected).is_some_and(|expected| digest_text(bytes) == expected)
}

fn digest_text(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Error::ImageProvenance);
    }
    serde_json::from_slice(bytes).map_err(|_| Error::ImageProvenance)
}

fn manifest(bytes: &[u8], expected: &str, image: &str) -> Result<Descriptor, Error> {
    if !verified(bytes, expected) {
        return Err(Error::ImageProvenance);
    }
    let manifest: Manifest = object(bytes)?;
    if manifest.schema_version != 2
        || manifest.media_type != MANIFEST
        || manifest.subject.is_some()
        || manifest.artifact_type.is_some()
        || manifest.config.media_type != CONFIG
        || sha256(&manifest.config.digest) != Some(image)
        || manifest.config.external()
        || !(1..=MAX_DOCUMENT).contains(&manifest.config.size)
        || !(1..=8).contains(&manifest.layers.len())
    {
        return Err(Error::ImageProvenance);
    }
    let mut remaining = MAX_LAYERS;
    for layer in manifest.layers {
        if !matches!(
            layer.media_type.as_str(),
            "application/vnd.oci.image.layer.v1.tar"
                | "application/vnd.oci.image.layer.v1.tar+gzip"
        ) || layer.external()
            || sha256(&layer.digest).is_none()
            || !(1..=remaining).contains(&layer.size)
        {
            return Err(Error::ImageProvenance);
        }
        remaining -= layer.size;
    }
    Ok(manifest.config)
}

fn config(bytes: &[u8], descriptor: &Descriptor) -> Result<(), Error> {
    if bytes.len() as u64 != descriptor.size || !verified(bytes, &descriptor.digest) {
        return Err(Error::ImageProvenance);
    }
    let platform: Platform = object(bytes)?;
    if platform.os == "linux" && platform.architecture == "amd64" {
        Ok(())
    } else {
        Err(Error::ImageProvenance)
    }
}

fn fetch(
    agent: &ureq::Agent,
    deadline: Instant,
    url: &str,
    media: &str,
    limit: u64,
) -> Result<Vec<u8>, Error> {
    let time = deadline.saturating_duration_since(Instant::now());
    if time.is_zero() {
        return Err(Error::ImageProvenance);
    }
    let mut response = agent
        .get(url)
        .config()
        .timeout_global(Some(time))
        .build()
        .header("Accept", media)
        .header("Accept-Encoding", "identity")
        .call()
        .map_err(|_| Error::ImageProvenance)?;
    let mut types = response.headers().get_all("Content-Type").iter();
    let mut encodings = response.headers().get_all("Content-Encoding").iter();
    if response.status() != StatusCode::OK
        || !types.next().is_some_and(|value| {
            value == media || (media == CONFIG && value == "application/octet-stream")
        })
        || types.next().is_some()
        || encodings.next().is_some_and(|value| value != "identity")
        || encodings.next().is_some()
    {
        return Err(Error::ImageProvenance);
    }
    response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|_| Error::ImageProvenance)
}

pub(super) fn verify(
    repository: &ImageRepository,
    manifest_digest: &str,
    image_id: &str,
    ca_pem: &[u8],
) -> Result<(), Error> {
    if sha256(manifest_digest).is_none() || !full_id(image_id) {
        return Err(Error::ImageProvenance);
    }
    let (authority, path) = repository
        .as_str()
        .split_once('/')
        .ok_or(Error::ImageProvenance)?;
    let roots = parse_pem(ca_pem)
        .map(|entry| match entry {
            Ok(PemItem::Certificate(cert)) => Ok(cert),
            _ => Err(Error::ImageProvenance),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if roots.is_empty() {
        return Err(Error::ImageProvenance);
    }
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .max_response_header_size(16 * 1024)
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::Rustls)
                .root_certs(RootCerts::from(roots))
                .build(),
        )
        .build()
        .new_agent();
    let origin = format!("https://{authority}/v2/{path}");
    let deadline = Instant::now() + TIMEOUT;
    let bytes = fetch(
        &agent,
        deadline,
        &format!("{origin}/manifests/{manifest_digest}"),
        MANIFEST,
        MAX_DOCUMENT,
    )?;
    let descriptor = manifest(&bytes, manifest_digest, image_id)?;
    let bytes = fetch(
        &agent,
        deadline,
        &format!("{origin}/blobs/{}", descriptor.digest),
        CONFIG,
        descriptor.size,
    )?;
    config(&bytes, &descriptor)
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::json;

    fn digest(bytes: &[u8]) -> String {
        format!("sha256:{}", digest_text(bytes))
    }

    #[test]
    fn verifies_exact_oci_manifest_and_config() {
        let bytes = br#"{"os":"linux","architecture":"amd64"}"#;
        let image = digest(bytes);
        let descriptor = json!({"mediaType": CONFIG, "digest": image, "size": bytes.len()});
        let mut document = json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": descriptor,
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest(b"layer"),
                "size": 10
            }]
        });
        let raw = document.to_string().into_bytes();
        let expected = digest(&raw);
        let id = sha256(&image).unwrap();
        let descriptor = manifest(&raw, &expected, id).unwrap();
        assert!(config(bytes, &descriptor).is_ok());
        assert!(config(br#"{"os":"linux","architecture":"arm64"}"#, &descriptor).is_err());
        assert!(manifest(&raw, &image, id).is_err());
        assert!(manifest(&raw, &expected, &"0".repeat(64)).is_err());
        document["layers"][0]["urls"] = json!(["https://registry.example/layer"]);
        let external = document.to_string().into_bytes();
        assert!(manifest(&external, &digest(&external), id).is_err());
    }

    #[test]
    fn rejects_unapproved_platform() {
        let bytes = br#"{"os":"linux","architecture":"arm64"}"#;
        let descriptor = Descriptor {
            media_type: CONFIG.into(),
            digest: digest(bytes),
            size: bytes.len() as u64,
            urls: None,
        };
        assert!(config(bytes, &descriptor).is_err());
    }
}
