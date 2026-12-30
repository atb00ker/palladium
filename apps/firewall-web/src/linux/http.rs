use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use palladium_firewall::contract::{MAX_REQUEST, v2};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock, watch};
use tokio::time::timeout;

use crate::linux::cache::{Cache, Read, Versions};
use crate::linux::config::{Config, GATE};
use crate::linux::credentials::{Credential, Credentials, Role, random_secret, valid_secret};
use crate::linux::local;

type HttpResponse = Response<Full<Bytes>>;
const COOKIE: &str = "palladium_session";
const CSRF: &str = "x-palladium-csrf";
const LIFETIME: Duration = Duration::from_secs(30 * 60);

#[derive(Clone)]
struct Session {
    credential: Credential,
    daemon: String,
    csrf: String,
    expiry: Instant,
}

pub struct Web {
    config: Config,
    sessions: Mutex<BTreeMap<String, Session>>,
    cache: Mutex<Cache>,
    expiry_sweep: Mutex<()>,
    access: RwLock<bool>,
    stop: watch::Sender<bool>,
    drained: watch::Receiver<Option<bool>>,
}

impl Web {
    pub fn new(
        config: Config,
        stop: watch::Sender<bool>,
        drained: watch::Receiver<Option<bool>>,
    ) -> Self {
        Self {
            config,
            sessions: Mutex::new(BTreeMap::new()),
            cache: Mutex::new(Cache::default()),
            expiry_sweep: Mutex::new(()),
            access: RwLock::new(true),
            stop,
            drained,
        }
    }

    pub async fn serve(
        self: Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<HttpResponse, Infallible> {
        Ok(self.route(request).await)
    }

    async fn route(&self, request: Request<Incoming>) -> HttpResponse {
        let path = request.uri().path().to_owned();
        if request.uri().query().is_some()
            || one_header(&request, &header::HOST) != Some(self.config.authority())
            || request.uri().authority().is_some()
        {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        }
        let Some(path) = path.strip_prefix(&self.config.base) else {
            return error(StatusCode::NOT_FOUND, "not_found");
        };

        if request.method() == Method::POST && path == "/api/v1/auth/disable" {
            return self.disable(request).await;
        }
        let active = self.access.read().await;
        if !*active {
            return error(StatusCode::SERVICE_UNAVAILABLE, "web_disabled");
        }

        if request.method() == Method::POST && path == "/api/v1/auth/login" {
            return self.login(request).await;
        }
        if request.method() == Method::GET {
            match path {
                "/" => {
                    return text(
                        "text/html; charset=utf-8",
                        include_str!("../../assets/index.html"),
                    );
                }
                "/style.css" => {
                    return text(
                        "text/css; charset=utf-8",
                        include_str!("../../assets/style.css"),
                    );
                }
                "/web.js" => {
                    return text(
                        "application/javascript; charset=utf-8",
                        include_str!("../../assets/web.js"),
                    );
                }
                _ => {}
            }
        }
        let Some((id, session)) = self.session(&request).await else {
            return error(StatusCode::UNAUTHORIZED, "sign_in_required");
        };
        if request.method() == Method::POST && !self.same_origin(&request, &session.csrf) {
            return error(StatusCode::FORBIDDEN, "origin_or_csrf");
        }
        if request.method() == Method::POST && path == "/api/v1/auth/logout" {
            self.close(&id).await;
            return self.signed_out(json!({"signed_out": true}));
        }
        if request.method() == Method::GET && path == "/api/v1/auth/session" {
            if self.live(&session).await.is_err() {
                self.close(&id).await;
                return error(StatusCode::UNAUTHORIZED, "session_expired");
            }
            let sessions = self.sessions.lock().await;
            if !sessions.contains_key(&id) || !credential_live(&session) {
                return error(StatusCode::UNAUTHORIZED, "session_expired");
            }
            return json_response(
                StatusCode::OK,
                json!({"csrf": session.csrf, "role": session.credential.role}),
            );
        }

        let refresh = one_header(
            &request,
            &header::HeaderName::from_static("x-palladium-refresh"),
        ) == Some("1");
        let operation = if request.method() == Method::GET {
            read_route(path)
        } else if request.method() == Method::POST {
            let Ok(operation) = body::<v2::Operation>(request).await else {
                return error(StatusCode::BAD_REQUEST, "invalid_request");
            };
            write_route(path, &operation).then_some(operation)
        } else {
            None
        };
        let Some(operation) = operation else {
            return error(StatusCode::NOT_FOUND, "not_found");
        };
        if !operation
            .required_grants()
            .iter()
            .all(|grant| session.credential.role.grants().contains(grant))
        {
            return error(StatusCode::FORBIDDEN, "permission_denied");
        }
        let capabilities = match self.live(&session).await {
            Ok(capabilities) => capabilities,
            Err(failure) => {
                self.close(&id).await;
                return local_error(failure);
            }
        };
        let result = self
            .read_or_call(&session, capabilities, operation, refresh)
            .await;
        if matches!(result, Err(local::Failure::Disconnected)) {
            self.close(&id).await;
            return error(StatusCode::SERVICE_UNAVAILABLE, "firewall_unavailable");
        }
        let sessions = self.sessions.lock().await;
        if !sessions.contains_key(&id) || !credential_live(&session) {
            return error(StatusCode::UNAUTHORIZED, "session_expired");
        }
        match result {
            Ok(value) => json_response(StatusCode::OK, value),
            Err(failure) => local_error(failure),
        }
    }

    async fn read_or_call(
        &self,
        session: &Session,
        capabilities: Value,
        operation: v2::Operation,
        refresh: bool,
    ) -> Result<Value, local::Failure> {
        if !matches!(
            operation,
            v2::Operation::Status {} | v2::Operation::Rules {} | v2::Operation::Workloads {}
        ) {
            if changes_device(&operation) {
                self.cache.lock().await.invalidate();
            }
            let result = local::call(Some(&session.daemon), operation).await;
            self.live(session).await?;
            return result;
        }
        let versions = |capabilities: &Value| {
            Versions::from_capabilities(
                capabilities,
                &session.daemon,
                &session.credential.id,
                &operation,
            )
        };
        let initial = versions(&capabilities).ok_or_else(stale_read)?;
        self.read_versioned(
            &initial,
            refresh,
            local::call(Some(&session.daemon), operation.clone()),
            async { Ok(versions(&self.live(session).await?)) },
        )
        .await
    }

    async fn read_versioned(
        &self,
        initial: &Versions,
        refresh: bool,
        fetch: impl Future<Output = Result<Value, local::Failure>>,
        verify: impl Future<Output = Result<Option<Versions>, local::Failure>>,
    ) -> Result<Value, local::Failure> {
        let action = self.cache.lock().await.begin(initial, refresh);
        let mut pending = None;
        let cached = match action {
            Read::Direct => None,
            Read::Hit(bytes) => Some(bytes),
            Read::Wait(mut receiver) => {
                let received = timeout(Duration::from_secs(8), receiver.changed()).await;
                if received.is_ok_and(|result| result.is_ok()) {
                    receiver.borrow().clone()
                } else {
                    None
                }
            }
            Read::Fetch(id) => {
                pending = Some(id);
                None
            }
        };
        let result = match cached {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| local::Failure::Disconnected),
            None => fetch.await,
        };
        let current = verify.await;
        let info = current.as_ref().ok().and_then(Option::as_ref);
        let accepted = if let Some(id) = pending {
            self.cache
                .lock()
                .await
                .finish(initial, &id, info, result.as_ref().ok())
        } else {
            info == Some(initial)
                && result
                    .as_ref()
                    .is_ok_and(|value| initial.matches_reply(value))
        };
        current?;
        if result.is_ok() && !accepted {
            return Err(stale_read());
        }
        result
    }

    async fn login(&self, request: Request<Incoming>) -> HttpResponse {
        if !self.same_origin(&request, "login") {
            return error(StatusCode::FORBIDDEN, "origin_or_csrf");
        }
        let Ok(login) = body::<Login>(request).await else {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        };
        let Some(credential) = Credentials::read()
            .ok()
            .and_then(|store| store.identify(&login.token))
        else {
            return error(StatusCode::UNAUTHORIZED, "invalid_credentials");
        };
        let (Ok(id), Ok(csrf)) = (random_secret(), random_secret()) else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "web_unavailable");
        };
        let mut sessions = self.sessions.lock().await;
        if sessions.len() >= 48 {
            return error(StatusCode::TOO_MANY_REQUESTS, "too_many_sessions");
        }
        let result = local::call(
            None,
            v2::Operation::OpenScopedSession {
                grants: credential.role.grants(),
            },
        )
        .await;
        let opened = match result {
            Ok(opened) => opened,
            Err(failure) => return local_error(failure),
        };
        let Some(daemon) = opened["session"].as_str().map(str::to_owned) else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "firewall_unavailable");
        };
        let session = Session {
            credential,
            daemon,
            csrf,
            expiry: Instant::now() + LIFETIME,
        };
        if let Err(failure) = self.live(&session).await {
            let _ = local::call(Some(&session.daemon), v2::Operation::CloseSession {}).await;
            return local_error(failure);
        }
        let mut response = json_response(
            StatusCode::OK,
            json!({"csrf": session.csrf, "role": session.credential.role}),
        );
        let cookie = self.cookie(&id, false);
        response.headers_mut().insert(header::SET_COOKIE, cookie);
        sessions.insert(id, session);
        response
    }

    async fn session(&self, request: &Request<Incoming>) -> Option<(String, Session)> {
        let token = cookie_id(one_header(request, &header::COOKIE)?)?;
        let session = self.sessions.lock().await.get(token).cloned()?;
        if session.expiry <= Instant::now() {
            self.close(token).await;
            return None;
        }
        Some((token.into(), session))
    }

    async fn live(&self, session: &Session) -> Result<Value, local::Failure> {
        if !credential_live(session) {
            return Err(local::Failure::Denied(v2::Error {
                code: v2::ErrorCode::PermissionDenied,
                message: "The web session has expired or was revoked.".into(),
            }));
        }
        let capabilities =
            local::call(Some(&session.daemon), v2::Operation::Capabilities {}).await?;
        let permissions =
            serde_json::from_value::<BTreeSet<v2::Grant>>(capabilities["permissions"].clone())
                .map_err(|_| local::Failure::Disconnected)?;
        if permissions != session.credential.role.grants().into_iter().collect()
            || !credential_live(session)
        {
            return Err(local::Failure::Denied(v2::Error {
                code: v2::ErrorCode::PermissionDenied,
                message: "The authorization for this web session changed.".into(),
            }));
        }
        Ok(capabilities)
    }

    pub async fn expire(&self) {
        let Ok(_sweep) = self.expiry_sweep.try_lock() else {
            return;
        };
        self.cache.lock().await.expire();
        let stale: Vec<_> = self
            .sessions
            .lock()
            .await
            .iter()
            .filter_map(|(id, session)| (!credential_live(session)).then_some(id.clone()))
            .collect();
        for id in stale {
            let active = self.access.read().await;
            if !*active {
                break;
            }
            self.close(&id).await;
        }
    }

    async fn close(&self, id: &str) -> bool {
        let session = self.sessions.lock().await.remove(id);
        if let Some(session) = session {
            self.cache.lock().await.invalidate();
            return local::call(Some(&session.daemon), v2::Operation::CloseSession {})
                .await
                .is_ok();
        }
        true
    }

    async fn disable(&self, request: Request<Incoming>) -> HttpResponse {
        let mut active = self.access.write().await;
        if !*active {
            return error(StatusCode::SERVICE_UNAVAILABLE, "web_disabled");
        }
        let Some((_, session)) = self.session(&request).await else {
            return error(StatusCode::UNAUTHORIZED, "sign_in_required");
        };
        if session.credential.role != Role::Administrator
            || !self.same_origin(&request, &session.csrf)
        {
            return error(StatusCode::FORBIDDEN, "permission_denied");
        }
        if !body::<Confirmation>(request)
            .await
            .is_ok_and(|confirmation| confirmation.confirm)
        {
            return error(StatusCode::BAD_REQUEST, "confirmation_required");
        }
        if let Err(failure) = self.live(&session).await {
            return local_error(failure);
        }
        if super::disable_gate().is_err() {
            return error(StatusCode::SERVICE_UNAVAILABLE, "web_disable_failed");
        }
        *active = false;
        let _ = self.stop.send(true);
        drop(active);
        let mut drained = self.drained.clone();
        let result = drained
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|state| *state)
            .unwrap_or(false);
        self.signed_out(json!({"disabled": true, "rollback_checked": result}))
    }

    pub async fn drain(&self) -> bool {
        *self.access.write().await = false;
        self.cache.lock().await.invalidate();
        let sessions = std::mem::take(&mut *self.sessions.lock().await);
        let mut sessions: Vec<_> = sessions.into_values().collect();
        sessions.sort_by_key(|session| session.credential.role != Role::Administrator);
        timeout(Duration::from_secs(12), async {
            let mut rollback_checked = true;
            for batch in sessions.chunks(4) {
                let mut tasks = tokio::task::JoinSet::new();
                for session in batch {
                    let token = session.daemon.clone();
                    tasks.spawn(async move {
                        local::call(Some(&token), v2::Operation::CloseSession {})
                            .await
                            .is_ok()
                    });
                }
                while let Some(done) = tasks.join_next().await {
                    rollback_checked &= done.unwrap_or(false);
                }
            }
            rollback_checked
        })
        .await
        .unwrap_or(false)
    }

    fn same_origin(&self, request: &Request<Incoming>, csrf: &str) -> bool {
        one_header(request, &header::ORIGIN) == Some(self.config.origin.as_str())
            && one_header(request, &header::HeaderName::from_static(CSRF))
                .is_some_and(|value| bool::from(value.as_bytes().ct_eq(csrf.as_bytes())))
    }

    fn cookie(&self, value: &str, delete: bool) -> HeaderValue {
        let secure = if self.config.tls.is_some() {
            "; Secure"
        } else {
            ""
        };
        let expiry = if delete { "; Max-Age=0" } else { "" };
        HeaderValue::from_str(&format!(
            "{COOKIE}={value}; Path={}/; HttpOnly; SameSite=Strict{expiry}{secure}",
            self.config.base
        ))
        .expect("validated cookie attributes")
    }

    fn signed_out(&self, value: Value) -> HttpResponse {
        let mut response = json_response(StatusCode::OK, value);
        response
            .headers_mut()
            .insert(header::SET_COOKIE, self.cookie("", true));
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        response
    }
}

fn credential_live(session: &Session) -> bool {
    session.expiry > Instant::now()
        && Path::new(GATE).exists()
        && Credentials::read().is_ok_and(|store| store.contains(&session.credential))
}

fn one_header<'a>(request: &'a Request<Incoming>, name: &header::HeaderName) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn cookie_id(value: &str) -> Option<&str> {
    let mut tokens = value.split(';').filter_map(|value| {
        let (name, value) = value.trim().split_once('=')?;
        (name == COOKIE).then_some(value)
    });
    let token = tokens.next()?;
    (tokens.next().is_none() && valid_secret(token)).then_some(token)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    confirm: bool,
}

async fn body<T: serde::de::DeserializeOwned>(request: Request<Incoming>) -> Result<T, ()> {
    if one_header(&request, &header::CONTENT_TYPE) != Some("application/json") {
        return Err(());
    }
    let bytes = timeout(
        Duration::from_secs(5),
        http_body_util::Limited::new(request.into_body(), MAX_REQUEST as usize).collect(),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?
    .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| ())
}

fn changes_device(operation: &v2::Operation) -> bool {
    use v2::Operation::*;
    matches!(
        operation,
        Apply { .. }
            | Remove { .. }
            | Replace { .. }
            | Switch { .. }
            | Confirm { .. }
            | Rollback { .. }
            | SetActivity { .. }
            | ClearActivity { .. }
    )
}

fn read_route(path: &str) -> Option<v2::Operation> {
    match path {
        "/api/v1/firewall/capabilities" => Some(v2::Operation::Capabilities {}),
        "/api/v1/firewall/status" => Some(v2::Operation::Status {}),
        "/api/v1/firewall/workloads" => Some(v2::Operation::Workloads {}),
        "/api/v1/firewall/rules" => Some(v2::Operation::Rules {}),
        "/api/v1/firewall/export" => Some(v2::Operation::Export {}),
        "/api/v1/firewall/activity-settings" => Some(v2::Operation::ActivitySettings {}),
        _ => None,
    }
}

fn write_route(path: &str, operation: &v2::Operation) -> bool {
    use v2::Operation::*;
    matches!(
        (path, operation),
        ("/api/v1/firewall/validate", Validate { .. })
            | ("/api/v1/firewall/validate-replace", ValidateReplace { .. })
            | ("/api/v1/firewall/apply", Apply { .. })
            | ("/api/v1/firewall/remove", Remove { .. })
            | ("/api/v1/firewall/replace", Replace { .. })
            | ("/api/v1/firewall/switch", Switch { .. })
            | ("/api/v1/firewall/confirm", Confirm { .. })
            | ("/api/v1/firewall/rollback", Rollback { .. })
            | ("/api/v1/firewall/activity", Activity { .. })
            | ("/api/v1/firewall/activity-changes", ActivityChanges { .. })
            | ("/api/v1/firewall/activity-settings", SetActivity { .. })
            | ("/api/v1/firewall/clear-activity", ClearActivity { .. })
    )
}

fn stale_read() -> local::Failure {
    local::Failure::Denied(v2::Error {
        code: v2::ErrorCode::StaleRevision,
        message: "Firewall state changed while loading. Refresh and retry.".into(),
    })
}

fn local_error(failure: local::Failure) -> HttpResponse {
    match failure {
        local::Failure::Disconnected => {
            error(StatusCode::SERVICE_UNAVAILABLE, "firewall_unavailable")
        }
        local::Failure::Denied(error) => {
            use v2::ErrorCode::*;
            let status = match error.code {
                PermissionDenied => StatusCode::FORBIDDEN,
                InvalidRequest => StatusCode::BAD_REQUEST,
                Unsupported => StatusCode::UNPROCESSABLE_ENTITY,
                Unavailable => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::CONFLICT,
            };
            json_response(status, json!({"error": error}))
        }
    }
}

fn error(status: StatusCode, code: &str) -> HttpResponse {
    json_response(status, json!({"error": {"code": code}}))
}

fn json_response(status: StatusCode, value: Value) -> HttpResponse {
    answer(status, "application/json", Bytes::from(value.to_string()))
}

fn text(kind: &'static str, text: &'static str) -> HttpResponse {
    answer(StatusCode::OK, kind, Bytes::from_static(text.as_bytes()))
}

fn answer(status: StatusCode, kind: &'static str, data: Bytes) -> HttpResponse {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, kind)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        .body(Full::new(data))
        .expect("static response header values")
}

#[cfg(test)]
mod tests {
    use std::future::{Future, ready};
    use std::pin::pin;
    use std::task::{Context, Waker};

    use palladium_firewall::contract::v2::{CachePolicy, ErrorCode, Grant, Operation};
    use serde_json::{Value, json};
    use tokio::sync::watch;

    use crate::linux::cache::{Read, Versions};
    use crate::linux::config::Config;
    use crate::linux::http::{Web, cookie_id, read_route, write_route};
    use crate::linux::local::Failure;

    fn web() -> Web {
        Web::new(
            Config::default(),
            watch::channel(false).0,
            watch::channel(None).1,
        )
    }

    fn workloads(inventory: &str) -> Value {
        json!({
            "rules_revision": "r1", "status_revision": "s1", "inventory_revision": inventory,
            "workloads": []
        })
    }

    fn versions(inventory: &str, enabled: bool) -> Versions {
        Versions::from_capabilities(
            &json!({
                "device": "host",
                "grant_generation": "g1",
                "permissions": ["policy.read"],
                "cache": CachePolicy { generation: "c1".into(), enabled, ..CachePolicy::default() },
                "revisions": {
                    "rules_revision": "r1", "status_revision": "s1", "inventory_revision": inventory
                },
            }),
            "session",
            "reader",
            &Operation::Workloads {},
        )
        .unwrap()
    }

    #[tokio::test]
    async fn direct_and_refresh_reads_reject_the_intermediate_inventory_reply() {
        for (cache, refresh) in [(false, false), (true, true)] {
            let web = web();
            let initial = versions("a", cache);
            let result = web
                .read_versioned(
                    &initial,
                    refresh,
                    ready(Ok(workloads("b"))),
                    ready(Ok(Some(versions("a", cache)))),
                )
                .await;
            assert!(
                matches!(result, Err(Failure::Denied(error)) if error.code == ErrorCode::StaleRevision)
            );

            let result = web
                .read_versioned(
                    &initial,
                    refresh,
                    ready(Ok(workloads("a"))),
                    ready(Ok(Some(versions("a", cache)))),
                )
                .await;
            assert!(matches!(result, Ok(payload) if payload == workloads("a")));
        }
    }

    #[tokio::test]
    async fn coalesced_and_cached_reads_keep_live_revision_checks() {
        let web = web();
        let initial = versions("a", true);
        let Read::Fetch(id) = web.cache.lock().await.begin(&initial, false) else {
            panic!("expected leader");
        };
        let read = web.read_versioned(
            &initial,
            false,
            async { panic!("coalesced read unexpectedly fetched") },
            ready(Ok(Some(versions("a", true)))),
        );
        let mut read = pin!(read);
        assert!(
            read.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(web.cache.lock().await.finish(
            &initial,
            &id,
            Some(&initial),
            Some(&workloads("a"))
        ));
        assert!(matches!(read.await, Ok(payload) if payload == workloads("a")));

        let result = web
            .read_versioned(
                &initial,
                false,
                async { panic!("cache hit unexpectedly fetched") },
                ready(Ok(Some(versions("b", true)))),
            )
            .await;
        assert!(
            matches!(result, Err(Failure::Denied(error)) if error.code == ErrorCode::StaleRevision)
        );
    }

    #[test]
    fn rejects_duplicate_cookie_names_and_accepts_only_exact_session_tokens() {
        let single = "a".repeat(64);
        assert_eq!(
            cookie_id(&format!("other=example; palladium_session={single}")),
            Some(single.as_str())
        );
        assert!(
            cookie_id(&format!(
                "palladium_session={single}; palladium_session={single}"
            ))
            .is_none()
        );
        assert!(cookie_id("palladium_session=short").is_none());
    }

    #[test]
    fn published_routes_have_explicit_operation_and_grant_boundaries() {
        assert_eq!(
            read_route("/api/v1/firewall/status")
                .unwrap()
                .required_grants(),
            &[Grant::StatusRead]
        );
        assert!(read_route("/api/v1/firewall/%73tatus").is_none());
        let write = Operation::Switch {
            on: false,
            expected_revision: "rules-3".into(),
        };
        assert!(write_route("/api/v1/firewall/switch", &write));
        assert!(!write_route("/api/v1/firewall/status", &write));
        assert!(!write_route(
            "/api/v1/firewall/switch",
            &Operation::OpenSession {}
        ));
    }
}
