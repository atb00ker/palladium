use std::time::Duration;

use serde_json::{Value, json};
use ureq::Agent;
use ureq::http::Response;
use ureq::{Body, RequestBuilder};

use crate::settings::{Provider, Settings, is_loopback};
use crate::{Error, anthropic, openai};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Models that think first take a while before they answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(300);
const RESPONSE_LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Anthropic,
    Openai,
}

/// A provider with its key.
pub struct Endpoint {
    agent: Agent,
    protocol: Protocol,
    base: String,
    model: String,
    key: Option<String>,
}

/// One answer of the model.
#[derive(Debug)]
pub struct Reply {
    /// As the provider sent it, to send back with the next request.
    pub message: Value,
    pub text: String,
    pub calls: Vec<Call>,
}

/// A tool the model wants to run.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub id: String,
    pub name: String,
    /// Nothing when the model did not write valid JSON.
    pub arguments: Option<Value>,
}

pub struct Outcome {
    pub text: String,
    pub is_error: bool,
}

/// The person's question. Both protocols write it the same way.
pub fn question(text: &str) -> Value {
    json!({"role": "user", "content": text})
}

impl Endpoint {
    pub fn new(settings: &Settings, key: Option<String>) -> Result<Self, Error> {
        let protocol = if settings.provider == Provider::Anthropic {
            Protocol::Anthropic
        } else {
            Protocol::Openai
        };
        Ok(Self::at(
            protocol,
            settings.base()?,
            settings.model.trim(),
            key,
        ))
    }

    fn at(protocol: Protocol, base: String, model: &str, key: Option<String>) -> Self {
        let mut config = Agent::config_builder();
        if is_loopback(&base) {
            // A proxy from the environment would get the key and the question without encryption.
            config = config.proxy(None);
        }
        let agent = config
            .http_status_as_error(false)
            // A redirect would carry the key and the question to another address.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(ANSWER_TIMEOUT))
            .user_agent(concat!("palladium/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Self {
            agent,
            protocol,
            base,
            model: model.to_owned(),
            key,
        }
    }

    pub fn send(&self, instructions: &str, messages: &[Value]) -> Result<Reply, Error> {
        let (path, body) = match self.protocol {
            Protocol::Anthropic => (
                "messages",
                anthropic::request(&self.model, instructions, messages),
            ),
            Protocol::Openai => (
                "chat/completions",
                openai::request(&self.model, instructions, messages),
            ),
        };
        let request = self.agent.post(format!("{}/{path}", self.base));
        let answer = read(self.sign(request).send_json(body))?;
        match self.protocol {
            Protocol::Anthropic => anthropic::reply(answer),
            Protocol::Openai => openai::reply(answer),
        }
    }

    /// The messages that carry the outcomes of all calls of one reply.
    pub fn results(&self, outcomes: &[(Call, Outcome)]) -> Vec<Value> {
        match self.protocol {
            Protocol::Anthropic => anthropic::results(outcomes),
            Protocol::Openai => openai::results(outcomes),
        }
    }

    pub fn models(&self) -> Result<Vec<String>, Error> {
        let query = match self.protocol {
            Protocol::Anthropic => "?limit=1000",
            Protocol::Openai => "",
        };
        let request = self.agent.get(format!("{}/models{query}", self.base));
        let answer = read(self.sign(request).call())?;
        let mut models: Vec<String> = answer["data"]
            .as_array()
            .ok_or(Error::Unreadable)?
            .iter()
            .filter_map(|model| model["id"].as_str())
            // Gemini lists its models with this folder in front.
            .map(|id| id.strip_prefix("models/").unwrap_or(id).to_owned())
            .collect();
        models.sort();
        Ok(models)
    }

    fn sign<Kind>(&self, request: RequestBuilder<Kind>) -> RequestBuilder<Kind> {
        let request = match self.protocol {
            Protocol::Anthropic => anthropic::HEADERS
                .iter()
                .fold(request, |request, (name, value)| {
                    request.header(*name, *value)
                }),
            Protocol::Openai => request,
        };
        match (&self.key, self.protocol) {
            (Some(key), Protocol::Anthropic) => request.header("x-api-key", key),
            (Some(key), Protocol::Openai) => {
                request.header("authorization", format!("Bearer {key}"))
            }
            (None, _) => request,
        }
    }
}

fn read(response: Result<Response<Body>, ureq::Error>) -> Result<Value, Error> {
    let mut response = response.map_err(|error| {
        tracing::warn!(error = %error, "assistant.request.failed");
        Error::Unreachable
    })?;
    let status = response.status();
    let body = response
        .body_mut()
        .with_config()
        .limit(RESPONSE_LIMIT)
        .read_json::<Value>();
    if status.is_success() {
        return body.map_err(|_| Error::Unreadable);
    }
    tracing::warn!(status = status.as_u16(), "assistant.request.refused");
    Err(match status.as_u16() {
        401 | 403 => Error::Key,
        402 | 429 | 529 => Error::Limited,
        status => Error::Refused {
            status,
            detail: body.map(|body| detail(&body)).unwrap_or_default(),
        },
    })
}

/// The provider's own words, such as the name of a model it does not know.
fn detail(body: &Value) -> String {
    body["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(|letter| !letter.is_control())
        .take(300)
        .collect()
}

#[cfg(test)]
impl Endpoint {
    pub fn anthropic_at(base: String) -> Self {
        Self::at(
            Protocol::Anthropic,
            base,
            "claude-opus-5-6",
            Some("secret".to_owned()),
        )
    }

    pub fn openai_at(base: String) -> Self {
        Self::at(Protocol::Openai, base, "model", Some("secret".to_owned()))
    }
}
