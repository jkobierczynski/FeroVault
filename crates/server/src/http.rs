// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The admin API (the paths are listed in `ferovault_api`), behind its
//! two doors.
//!
//! - **Local** ([`Door::Local`]): plain HTTP on loopback. The Host header
//!   must name the API's own loopback address (this stops DNS rebinding),
//!   a request with an `Origin` header (a web page) is refused, and every
//!   request needs the local admin token. It acts as an administrator.
//! - **Remote** ([`Door::Remote`], see [`crate::remote`]): HTTPS. A request
//!   comes from a paired device: its client certificate, or a device token
//!   sent from the extension origin it paired from. The pairing paths are
//!   open, and guarded by the one-time code.
//!
//! Then the device's role must reach the path's role ([`need`]); a path
//! not in the table needs an administrator. Every request that changes
//! something, and every refusal, goes into the audit log.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ferovault_api::{self as api, Role};
use ferovault_pairing as pairing;
use ferovault_store::CaptureInfo;
use serde::Deserialize;

use crate::app::Server;
use crate::devices::{PairError, Refused, Who};

/// An error answer.
pub struct ApiErr(StatusCode, String);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        let mut r = (self.0, Json(api::ApiError { error: self.1 })).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            r.headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().expect("valid"));
        }
        r
    }
}

impl From<ferovault_store::Error> for ApiErr {
    fn from(e: ferovault_store::Error) -> Self {
        match e {
            ferovault_store::Error::CaptureNotFound(id) => {
                Self(StatusCode::NOT_FOUND, format!("no capture {id}"))
            }
            e => Self(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        }
    }
}

impl From<crate::Error> for ApiErr {
    fn from(e: crate::Error) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

type Reply<T> = Result<Json<T>, ApiErr>;

/// Which door a request came through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Door {
    /// Plain HTTP on loopback, with the local admin token.
    Local,
    /// HTTPS for paired devices.
    Remote,
}

/// The SHA-256 of the client certificate a remote connection showed.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub Option<[u8; 32]>);

/// The role a path needs; None for the open pairing paths. Paths not
/// listed need an administrator.
pub fn need(method: &Method, path: &str) -> Option<Role> {
    let p = path.strip_prefix(api::PREFIX).unwrap_or(path);
    let m = method.as_str();
    Some(match (m, p) {
        ("POST", "/pair/start" | "/pair/finish") => return None,
        ("GET", "/status" | "/mode" | "/captures" | "/captures/{id}") => Role::Viewer,
        ("PUT", "/mode") | ("POST", "/marks") => Role::Archiver,
        _ => Role::Admin,
    })
}

/// The API's routes for a door, behind its checks.
pub fn router(server: Arc<Server>, door: Door) -> Router {
    let p = |s: &str| format!("{}{s}", api::PREFIX);
    let mut r = Router::new()
        .route(&p("/status"), get(status))
        .route(&p("/proxy/start"), post(proxy_start))
        .route(&p("/proxy/stop"), post(proxy_stop))
        .route(&p("/mode"), get(mode_get).put(mode_put))
        .route(&p("/captures"), get(captures))
        .route(&p("/captures/{id}"), get(capture).delete(trash))
        .route(&p("/captures/{id}/restore"), post(restore))
        .route(&p("/marks"), post(mark))
        .route(&p("/devices"), get(devices_list))
        .route(
            &p("/devices/pairing"),
            post(pairing_new).delete(pairing_cancel),
        )
        .route(&p("/devices/{id}/revoke"), post(revoke))
        .route(&p("/audit"), get(audit));
    if door == Door::Remote {
        r = r
            .route(&p("/pair/start"), post(pair_start))
            .route(&p("/pair/finish"), post(pair_finish));
    }
    r.route_layer(middleware::from_fn(role))
        .fallback(|| async { ApiErr(StatusCode::NOT_FOUND, "no such API path".into()) })
        .layer(middleware::from_fn_with_state(server.clone(), audit_layer))
        .layer(middleware::from_fn_with_state(
            (server.clone(), door),
            guard,
        ))
        .with_state(server)
}

/// Who may enter, by door; the [`Who`] goes on to the handlers. The open
/// pairing paths pass without one.
async fn guard(
    State((s, door)): State<(Arc<Server>, Door)>,
    mut req: Request,
    next: Next,
) -> Response {
    let action = format!("{} {}", req.method(), req.uri().path());
    let who = match door {
        Door::Local => local(&s, req.headers()).map(Some),
        Door::Remote => {
            let peer = req.extensions().get::<Peer>().and_then(|p| p.0);
            remote(&s, req.method(), req.uri().path(), req.headers(), peer)
        }
    };
    match who {
        Ok(Some(w)) => {
            req.extensions_mut().insert(w);
        }
        Ok(None) => {}
        Err((e, who, why)) => {
            s.devices().audit(
                who.as_ref(),
                &format!("refused: {why}: {action}"),
                e.0.as_u16(),
                None,
                now_ms(),
            );
            return e.into_response();
        }
    }
    next.run(req).await
}

type Refusal = (ApiErr, Option<Who>, &'static str);

fn local(s: &Server, h: &HeaderMap) -> Result<Who, Refusal> {
    let port = s.config().api.listen.port();
    let host = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ok_host = ["localhost", "127.0.0.1", "[::1]"]
        .iter()
        .any(|n| host == format!("{n}:{port}"));
    if !ok_host {
        return Err((
            ApiErr(
                StatusCode::FORBIDDEN,
                format!(
                    "the Host header must be localhost:{port}, 127.0.0.1:{port} or [::1]:{port}"
                ),
            ),
            None,
            "host",
        ));
    }
    if h.contains_key(header::ORIGIN) {
        return Err((
            ApiErr(
                StatusCode::FORBIDDEN,
                "requests from web pages are refused".into(),
            ),
            None,
            "web page",
        ));
    }
    if !crate::token::same(bearer(h).as_bytes(), s.token().as_bytes()) {
        return Err((
            ApiErr(
                StatusCode::UNAUTHORIZED,
                format!(
                    "missing or wrong admin token (see {} in the data folder)",
                    api::TOKEN_FILE
                ),
            ),
            None,
            "no admin token",
        ));
    }
    Ok(Who::local())
}

fn bearer(h: &HeaderMap) -> &str {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim()
}

fn remote(
    s: &Server,
    method: &Method,
    path: &str,
    h: &HeaderMap,
    peer: Option<[u8; 32]>,
) -> Result<Option<Who>, Refusal> {
    if need(method, path).is_none() {
        return Ok(None);
    }
    let origin = h.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let r = match peer {
        Some(fp) => {
            if origin.is_some() {
                return Err((
                    ApiErr(
                        StatusCode::FORBIDDEN,
                        "requests from web pages are refused".into(),
                    ),
                    None,
                    "web page",
                ));
            }
            s.devices().by_cert(&fp)
        }
        None if !bearer(h).is_empty() => s.devices().by_token(bearer(h), origin),
        None => {
            return Err((
                ApiErr(
                    StatusCode::UNAUTHORIZED,
                    "pair this device first: a client certificate or a device token is needed"
                        .into(),
                ),
                None,
                "not paired",
            ));
        }
    };
    r.map(Some).map_err(|e| match e {
        Refused::Unknown => (
            ApiErr(StatusCode::UNAUTHORIZED, "not a paired device".into()),
            None,
            "unknown device",
        ),
        Refused::Revoked(w) => (
            ApiErr(StatusCode::FORBIDDEN, "this device was revoked".into()),
            Some(w),
            "revoked",
        ),
        Refused::Origin(w) => (
            ApiErr(
                StatusCode::FORBIDDEN,
                "this device token works only from the extension that paired".into(),
            ),
            Some(w),
            "wrong origin",
        ),
    })
}

/// The device's role must reach the path's.
async fn role(path: MatchedPath, req: Request, next: Next) -> Response {
    if let Some(needed) = need(req.method(), path.as_str()) {
        let have = req.extensions().get::<Who>().map(|w| w.role);
        if have.is_none_or(|r| r < needed) {
            return ApiErr(
                StatusCode::FORBIDDEN,
                format!("this needs the {needed:?} role; the device has {have:?}").to_lowercase(),
            )
            .into_response();
        }
    }
    next.run(req).await
}

/// Every request that is not a GET goes into the audit log, with its
/// answer's status.
async fn audit_layer(State(s): State<Arc<Server>>, req: Request, next: Next) -> Response {
    if req.method() == Method::GET {
        return next.run(req).await;
    }
    let action = format!("{} {}", req.method(), req.uri().path());
    let who = req.extensions().get::<Who>().cloned();
    let r = next.run(req).await;
    s.devices()
        .audit(who.as_ref(), &action, r.status().as_u16(), None, now_ms());
    r
}

/// Run store work off the async threads.
async fn blocking<T: Send + 'static>(
    s: &Arc<Server>,
    f: impl FnOnce(&Server) -> Result<T, ApiErr> + Send + 'static,
) -> Result<T, ApiErr> {
    let s = s.clone();
    tokio::task::spawn_blocking(move || f(&s))
        .await
        .map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

async fn status(State(s): State<Arc<Server>>) -> Reply<api::Status> {
    let proxy = s.proxy_status().await;
    let store = blocking(&s, |s| {
        let st = s.store().stats()?;
        let sp = s.store().space()?;
        Ok(api::StoreStatus {
            captures: st.captures,
            stored_bytes: st.stored_bytes,
            trashed: s.store().trashed()?.len() as u64,
            free_bytes: sp.free,
            reserve_bytes: sp.reserve,
            recording: sp.recording,
        })
    })
    .await?;
    Ok(Json(api::Status {
        version: env!("CARGO_PKG_VERSION").into(),
        uptime_s: s.uptime_s(),
        proxy,
        store,
    }))
}

async fn proxy_start(State(s): State<Arc<Server>>) -> Reply<api::ProxyStatus> {
    Ok(Json(s.start_proxy().await?))
}

async fn proxy_stop(State(s): State<Arc<Server>>) -> Reply<api::ProxyStatus> {
    Ok(Json(s.stop_proxy().await))
}

async fn mode_get(State(s): State<Arc<Server>>) -> Reply<api::Mode> {
    Ok(Json(crate::app::from_proxy(s.mode())))
}

async fn mode_put(
    State(s): State<Arc<Server>>,
    body: Result<Json<api::Mode>, axum::extract::rejection::JsonRejection>,
) -> Reply<api::Mode> {
    let Json(m) = body.map_err(|e| ApiErr(StatusCode::BAD_REQUEST, e.body_text()))?;
    Ok(Json(s.set_mode(m).await))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    before: Option<i64>,
    prefix: Option<String>,
    limit: Option<usize>,
}

async fn captures(
    State(s): State<Arc<Server>>,
    q: Result<Query<ListQuery>, axum::extract::rejection::QueryRejection>,
) -> Reply<api::CapturePage> {
    let Query(q) = q.map_err(|e| ApiErr(StatusCode::BAD_REQUEST, e.body_text()))?;
    let limit = q.limit.unwrap_or(api::DEFAULT_PAGE);
    if limit == 0 || limit > api::MAX_PAGE {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("limit must be 1 to {}", api::MAX_PAGE),
        ));
    }
    blocking(&s, move |s| {
        let list = s
            .store()
            .captures_page(q.before, q.prefix.as_deref(), limit)?;
        let next = (list.len() == limit)
            .then(|| list.last().map(|c| c.id))
            .flatten();
        let captures = list
            .into_iter()
            .map(|c| describe(s, c, None))
            .collect::<Result<_, _>>()?;
        Ok(Json(api::CapturePage { captures, next }))
    })
    .await
}

fn describe(
    s: &Server,
    c: CaptureInfo,
    trashed: Option<Option<i64>>,
) -> Result<api::Capture, ApiErr> {
    let trashed_at = match trashed {
        Some(t) => t,
        None => s.store().trashed_at(c.id)?,
    };
    Ok(api::Capture {
        id: c.id,
        pinned: s.store().is_pinned(c.id)?,
        page_url: c.page_url,
        captured_at: c.captured_at,
        trashed_at,
    })
}

async fn capture(State(s): State<Arc<Server>>, Path(id): Path<i64>) -> Reply<api::Capture> {
    blocking(&s, move |s| {
        let c = s.store().capture(id)?;
        Ok(Json(describe(s, c, None)?))
    })
    .await
}

async fn trash(State(s): State<Arc<Server>>, Path(id): Path<i64>) -> Reply<api::Capture> {
    blocking(&s, move |s| {
        let c = s.store().capture(id)?;
        let now = now_ms();
        s.store().trash(id, now)?;
        tracing::info!(capture = id, "moved to the trash through the API");
        Ok(Json(describe(s, c, Some(Some(now)))?))
    })
    .await
}

async fn restore(State(s): State<Arc<Server>>, Path(id): Path<i64>) -> Reply<api::Capture> {
    blocking(&s, move |s| {
        let c = s.store().capture(id)?;
        s.store().restore(id)?;
        tracing::info!(capture = id, "restored from the trash through the API");
        Ok(Json(describe(s, c, Some(None))?))
    })
    .await
}

async fn mark(
    State(s): State<Arc<Server>>,
    body: Result<Json<api::MarkRequest>, axum::extract::rejection::JsonRejection>,
) -> Reply<api::MarkResult> {
    use ferovault_crawler::mark::{MarkError, MarkOptions};
    let Json(m) = body.map_err(|e| ApiErr(StatusCode::BAD_REQUEST, e.body_text()))?;
    let Some(cfg) = s.fetch_config().await else {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            "the proxy is stopped; start it to mark a page".into(),
        ));
    };
    if !s.mode().records() {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            format!(
                "the proxy is in {:?} mode, which does not fetch or record",
                crate::app::from_proxy(s.mode())
            ),
        ));
    }
    let fetcher = ferovault_crawler::Fetcher::new(cfg)
        .map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let o = MarkOptions {
        private_network: m.private_network,
    };
    let r = ferovault_crawler::mark::mark(&fetcher, &m.url, o)
        .await
        .map_err(|e| match e {
            MarkError::Url(_) | MarkError::Private(_) => {
                ApiErr(StatusCode::BAD_REQUEST, e.to_string())
            }
            MarkError::Fetch(e) => ApiErr(
                StatusCode::BAD_GATEWAY,
                format!("could not fetch {}: {e}", m.url),
            ),
        })?;
    let id = s.write_page(&m.url).await;
    tracing::info!(url = %m.url, capture = ?id, files = r.files, "page marked through the API");
    let capture = match id {
        Some(id) => Some(
            blocking(&s, move |s| {
                let c = s.store().capture(id)?;
                describe(s, c, Some(None))
            })
            .await?,
        ),
        None => None,
    };
    Ok(Json(api::MarkResult {
        capture,
        status: r.status,
        files: r.files,
        failed: r
            .failed
            .into_iter()
            .map(|(url, error)| api::MarkFailure { url, error })
            .collect(),
        private: r.private,
        skipped: r.skipped,
    }))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

async fn devices_list(State(s): State<Arc<Server>>) -> Reply<Vec<api::Device>> {
    Ok(Json(s.devices().list()))
}

async fn pairing_new(
    State(s): State<Arc<Server>>,
    body: Result<Json<api::PairingRequest>, axum::extract::rejection::JsonRejection>,
) -> Reply<api::PairingCode> {
    let Json(p) = body.map_err(|e| ApiErr(StatusCode::BAD_REQUEST, e.body_text()))?;
    let Some(remote) = s.config().api.remote else {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            "the remote door is off; set [api] remote in the server config".into(),
        ));
    };
    let name = p.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "a device name is 1 to 100 characters".into(),
        ));
    }
    let (code, expires_at) = s.devices().new_code(name.into(), p.role, now_ms());
    tracing::info!(name, role = ?p.role, "pairing code made");
    Ok(Json(api::PairingCode {
        code,
        expires_at,
        remote: Some(remote.to_string()),
    }))
}

async fn pairing_cancel(State(s): State<Arc<Server>>) -> Result<StatusCode, ApiErr> {
    Ok(if s.devices().cancel_code() {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    })
}

async fn revoke(State(s): State<Arc<Server>>, Path(id): Path<String>) -> Reply<api::Device> {
    let d = s.devices().revoke(&id, now_ms())?;
    let d = d.ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, format!("no device {id}")))?;
    tracing::info!(device = %d.id, name = %d.name, "device revoked");
    Ok(Json(d))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    before: Option<u64>,
    limit: Option<usize>,
}

async fn audit(
    State(s): State<Arc<Server>>,
    q: Result<Query<AuditQuery>, axum::extract::rejection::QueryRejection>,
) -> Reply<api::AuditPage> {
    let Query(q) = q.map_err(|e| ApiErr(StatusCode::BAD_REQUEST, e.body_text()))?;
    let limit = q.limit.unwrap_or(api::DEFAULT_PAGE);
    if limit == 0 || limit > api::MAX_PAGE {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("limit must be 1 to {}", api::MAX_PAGE),
        ));
    }
    blocking(&s, move |s| {
        Ok(Json(s.devices().audit_page(q.before, limit)?))
    })
    .await
}

fn pair_err(e: PairError) -> ApiErr {
    match e {
        PairError::NoCode => ApiErr(
            StatusCode::FORBIDDEN,
            "no pairing code is waiting: it expired, was used, or had too many wrong tries".into(),
        ),
        PairError::NoSession => ApiErr(
            StatusCode::FORBIDDEN,
            "this pairing exchange expired; start again".into(),
        ),
        PairError::Bad(m) => ApiErr(StatusCode::BAD_REQUEST, m),
        PairError::Mismatch { left } => ApiErr(
            StatusCode::FORBIDDEN,
            format!(
                "wrong pairing code, or a machine in the middle shows another \
                 certificate; {left} tries left"
            ),
        ),
    }
}

async fn pair_start(
    State(s): State<Arc<Server>>,
    body: Result<Json<api::PairStart>, axum::extract::rejection::JsonRejection>,
) -> Reply<api::PairStarted> {
    let Json(p) = body.map_err(|e| ApiErr(StatusCode::BAD_REQUEST, e.body_text()))?;
    let msg = pairing::unhex(&p.msg)
        .ok_or_else(|| ApiErr(StatusCode::BAD_REQUEST, "msg is not hex".into()))?;
    let (session, msg) = s.devices().pair_start(&msg, now_ms()).map_err(pair_err)?;
    Ok(Json(api::PairStarted {
        session,
        msg: pairing::hex(&msg),
    }))
}

async fn pair_finish(
    State(s): State<Arc<Server>>,
    headers: HeaderMap,
    body: Result<Json<api::PairFinish>, axum::extract::rejection::JsonRejection>,
) -> Reply<api::Paired> {
    let Json(p) = body.map_err(|e| ApiErr(StatusCode::BAD_REQUEST, e.body_text()))?;
    let Some((_, fp)) = s.remote_cert() else {
        return Err(ApiErr(
            StatusCode::CONFLICT,
            "the remote door is off".into(),
        ));
    };
    let confirm = pairing::unhex(&p.confirm)
        .ok_or_else(|| ApiErr(StatusCode::BAD_REQUEST, "confirm is not hex".into()))?;
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let now = now_ms();
    let ca = s.admin_ca();
    let mut pem = None;
    let (n, _der) = s
        .devices()
        .pair_finish(
            crate::devices::Finish {
                session: &p.session,
                server_cert_sha256: fp,
                csr: p.csr.as_deref(),
                origin,
                confirm: &confirm,
                now,
            },
            |csr, id| {
                let (der, p) = ca
                    .sign_device(csr, id, time::OffsetDateTime::now_utc())
                    .map_err(|e| format!("the certificate request: {e}"))?;
                pem = Some(p);
                Ok(der.to_vec())
            },
        )
        .map_err(|e| {
            if let PairError::Mismatch { left } = e {
                s.devices().audit(
                    None,
                    "pairing: wrong code or certificate",
                    403,
                    Some(format!("{left} tries left")),
                    now,
                );
            }
            pair_err(e)
        })?;
    let mut out = api::Paired {
        device: n.device.clone(),
        certificate: pem,
        token: n.token,
        ca: ca.cert().pem(),
        confirm: String::new(),
    };
    out.confirm = pairing::hex(&n.key.server_confirm(fp, &out.confirmed()));
    let who = Who {
        id: n.device.id.clone(),
        name: n.device.name.clone(),
        role: n.device.role,
    };
    s.devices().audit(
        Some(&who),
        "paired",
        200,
        Some(format!("{:?} {:?}", n.device.kind, n.device.role).to_lowercase()),
        now,
    );
    tracing::info!(device = %n.device.id, name = %n.device.name, role = ?n.device.role, "device paired");
    Ok(Json(out))
}
