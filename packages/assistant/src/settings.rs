use std::fs;
use std::io::{ErrorKind, Write};
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use ureq::http::Uri;

use crate::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Anthropic,
    Openai,
    Gemini,
    Openrouter,
    Ollama,
    /// Any server that speaks the OpenAI Chat Completions API.
    Custom,
}

impl Provider {
    pub(crate) fn address(self) -> Option<&'static str> {
        match self {
            Self::Anthropic => Some("https://api.anthropic.com/v1"),
            Self::Openai => Some("https://api.openai.com/v1"),
            Self::Gemini => Some("https://generativelanguage.googleapis.com/v1beta/openai"),
            Self::Openrouter => Some("https://openrouter.ai/api/v1"),
            Self::Ollama => Some("http://localhost:11434/v1"),
            Self::Custom => None,
        }
    }

    /// Whether a person may point it at a server of their own.
    fn is_movable(self) -> bool {
        matches!(self, Self::Ollama | Self::Custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub provider: Provider,
    pub model: String,
    /// The address of the person's own server, up to and including `/v1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

impl Settings {
    pub(crate) fn load() -> Option<Self> {
        let settings: Self = serde_json::from_slice(&fs::read(file()?).ok()?).ok()?;
        settings.check().ok()?;
        Some(settings)
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        self.base()?;
        if self.model.trim().is_empty() {
            return Err(Error::Invalid("Choose a model."));
        }
        Ok(())
    }

    pub(crate) fn save(&self) -> Result<(), Error> {
        let path = file().ok_or(Error::Storage)?;
        let folder = path.parent().ok_or(Error::Storage)?;
        let write = || -> std::io::Result<()> {
            fs::create_dir_all(folder)?;
            let mut file = tempfile::NamedTempFile::new_in(folder)?;
            serde_json::to_writer(&mut file, self)?;
            file.flush()?;
            file.persist(&path)?;
            Ok(())
        };
        write().map_err(|_| Error::Storage)
    }

    pub(crate) fn remove() -> Result<(), Error> {
        match fs::remove_file(file().ok_or(Error::Storage)?) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(Error::Storage),
            _ => Ok(()),
        }
    }

    /// The address requests go to, without a slash at the end.
    pub(crate) fn base(&self) -> Result<String, Error> {
        let own = self
            .address
            .as_deref()
            .map(str::trim)
            .filter(|address| !address.is_empty() && self.provider.is_movable());
        let address = own
            .or(self.provider.address())
            .ok_or(Error::Invalid("Enter the address of your server."))?
            .trim_end_matches('/');
        let invalid = Error::Invalid("Enter an address such as https://ai.example.com/v1.");
        let Ok(uri) = address.parse::<Uri>() else {
            return Err(invalid);
        };
        let (Some(scheme), Some(host)) = (uri.scheme_str(), uri.host()) else {
            return Err(invalid);
        };
        if uri.query().is_some()
            || uri
                .authority()
                .is_some_and(|part| part.as_str().contains('@'))
        {
            return Err(invalid);
        }
        match scheme {
            "https" => {}
            "http" if is_own_machine(host) => {}
            "http" => {
                return Err(Error::Invalid(
                    "Use an https address. Plain http would show your key and applications to the network.",
                ));
            }
            _ => return Err(invalid),
        }
        Ok(address.to_owned())
    }
}

/// Whether an address from `Settings::base` leads to this machine.
pub(crate) fn is_loopback(address: &str) -> bool {
    address
        .parse::<Uri>()
        .is_ok_and(|uri| uri.host().is_some_and(is_own_machine))
}

fn is_own_machine(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn file() -> Option<PathBuf> {
    let folder = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| Some(std::env::home_dir()?.join(".config")))?;
    Some(folder.join("palladium/assistant.json"))
}
