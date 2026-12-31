//! Canonical repository keys for container firewall policy.
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ImageRepository(String);

impl ImageRepository {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ImageRepository {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let parsed = named_reference(&value, false)
            .filter(|reference| reference.repository.as_str() == value)
            .ok_or("Expected a canonical image repository without a tag or digest")?;
        Ok(parsed.repository)
    }
}

impl From<ImageRepository> for String {
    fn from(repository: ImageRepository) -> Self {
        repository.0
    }
}

pub struct NamedReference<'a> {
    pub repository: ImageRepository,
    pub digest: Option<&'a str>,
}

pub(crate) fn full_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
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

pub fn named_reference(value: &str, docker_default: bool) -> Option<NamedReference<'_>> {
    if value.len() > 512 || full_id(value) || value.starts_with("sha256:") {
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
    Some(NamedReference {
        repository: ImageRepository(repository),
        digest,
    })
}

#[cfg(test)]
mod tests {
    use crate::image_repository::ImageRepository;

    #[test]
    fn persisted_keys_require_the_canonical_repository() {
        let canonical = "docker.io/atb00ker/palladium";
        let key: ImageRepository = serde_json::from_value(serde_json::json!(canonical)).unwrap();
        assert_eq!(key.as_str(), canonical);
        assert_eq!(serde_json::to_value(key).unwrap(), canonical);
        for invalid in [
            "atb00ker/palladium",
            "docker.io/atb00ker/palladium:latest",
            "index.docker.io/atb00ker/palladium",
            "docker.io/library/../palladium",
            "registry.example:05000/team/palladium",
        ] {
            assert!(serde_json::from_value::<ImageRepository>(serde_json::json!(invalid)).is_err());
        }
    }
}
