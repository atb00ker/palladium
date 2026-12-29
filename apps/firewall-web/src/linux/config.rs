use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hyper::Uri;
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
use serde::Deserialize;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub const CONFIG: &str = "/etc/palladium/firewall-web.json";
pub const CREDENTIALS: &str = "/etc/palladium/firewall-web-credentials.json";
pub const GATE: &str = "/var/lib/palladium-web/gate/enabled";

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub bind: SocketAddr,
    pub origin: String,
    pub base: String,
    pub tls: Option<Tls>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    certificate: PathBuf,
    private_key: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: ([127, 0, 0, 1], 24817).into(),
            origin: "http://127.0.0.1:24817".into(),
            base: String::new(),
            tls: None,
        }
    }
}

impl Config {
    pub fn load() -> Result<Self, String> {
        let config = match root_file(Path::new(CONFIG), 32 * 1024) {
            Ok(bytes) => {
                serde_json::from_slice::<Self>(&bytes).map_err(|error| error.to_string())?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(error) => return Err(format!("Cannot open {CONFIG}: {error}")),
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        let uri = self
            .origin
            .parse::<Uri>()
            .map_err(|_| "Enter a valid web origin.")?;
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        if uri.scheme_str() != Some(scheme)
            || uri.authority().is_none_or(|authority| {
                authority.as_str().is_empty() || authority.as_str().contains('@')
            })
            || uri.path() != "/"
            || uri.query().is_some()
            || self.origin.ends_with('/')
            || self.bind.port() == 0
            || (!self.bind.ip().is_loopback() && self.tls.is_none())
        {
            return Err(
                "Use a canonical origin with no path, and HTTPS for non-loopback access.".into(),
            );
        }
        if !self.base.is_empty()
            && (self.base.len() > 128
                || !self.base.starts_with('/')
                || self.base[1..].split('/').any(|part| {
                    part.is_empty()
                        || part == "."
                        || part == ".."
                        || !part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
                }))
        {
            return Err(
                "Use an absolute base path with safe path segments and no trailing slash.".into(),
            );
        }
        Ok(())
    }

    pub fn authority(&self) -> &str {
        self.origin
            .split_once("://")
            .map_or("", |(_, authority)| authority)
    }

    pub fn tls_acceptor(&self) -> Result<Option<TlsAcceptor>, String> {
        let Some(tls) = &self.tls else {
            return Ok(None);
        };
        let certificate = root_file(&tls.certificate, 512 * 1024)
            .map_err(|error| format!("Cannot read TLS certificate: {error}"))?;
        let key = root_file(&tls.private_key, 32 * 1024)
            .map_err(|error| format!("Cannot read TLS private key: {error}"))?;
        let chain = CertificateDer::pem_slice_iter(&certificate)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        let key = PrivateKeyDer::from_pem_slice(&key).map_err(|error| error.to_string())?;
        let config = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|error| error.to_string())?;
        Ok(Some(TlsAcceptor::from(Arc::new(config))))
    }
}

pub fn root_file(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let descriptor = openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?;
    let file = File::from(descriptor);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other("Expected a root-owned regular file."));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::other("The file exceeds its size limit."));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use crate::linux::config::Config;

    #[test]
    fn rejects_insecure_remote_or_noncanonical_origins() {
        let default = Config::default();
        assert!(default.validate().is_ok());
        let insecure = Config {
            bind: ([0, 0, 0, 0], 24817).into(),
            ..Config::default()
        };
        assert!(insecure.validate().is_err());
        let bad_origin = Config {
            origin: "http://127.0.0.1:24817/elsewhere".into(),
            ..Config::default()
        };
        assert!(bad_origin.validate().is_err());
        let bad_base = Config {
            base: "/a/../b".into(),
            ..Config::default()
        };
        assert!(bad_base.validate().is_err());
        let prefixed = Config {
            base: "/palladium".into(),
            ..Config::default()
        };
        assert!(prefixed.validate().is_ok());
    }
}
