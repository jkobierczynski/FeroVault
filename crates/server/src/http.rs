// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The admin API over HTTP (the paths are listed in `ferovault_api`).
//!
//! Every request passes three checks before it reaches a handler:
//!
//! - **Host.** It must name the API's own loopback address (`localhost`,
//!   `127.0.0.1` or `[::1]` with the API port). A web page that points its
//!   own host name at 127.0.0.1 (DNS rebinding) is refused.
//! - **Origin.** A request with an `Origin` header comes from a web page
//!   (or the extension, which gets its own key in step 1i) and is refused.
//! - **Token.** `Authorization: Bearer <token>` with the admin token.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ferovault_api as api;
use ferovault_store::CaptureInfo;
use serde::Deserialize;

use crate::app::Server;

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

/// The API's routes, behind the checks.
pub fn router(server: Arc<Server>) -> Router {
    let v1 = Router::new()
        .route("/status", get(status))
        .route("/proxy/start", post(proxy_start))
        .route("/proxy/stop", post(proxy_stop))
        .route("/mode", get(mode_get).put(mode_put))
        .route("/captures", get(captures))
        .route("/captures/{id}", get(capture).delete(trash))
        .route("/captures/{id}/restore", post(restore))
        .route("/marks", post(mark));
    Router::new()
        .nest(api::PREFIX, v1)
        .fallback(|| async { ApiErr(StatusCode::NOT_FOUND, "no such API path".into()) })
        .layer(middleware::from_fn_with_state(server.clone(), guard))
        .with_state(server)
}

async fn guard(State(s): State<Arc<Server>>, req: Request, next: Next) -> Response {
    if let Err(e) = allowed(&s, req.headers()) {
        return e.into_response();
    }
    next.run(req).await
}

fn allowed(s: &Server, h: &HeaderMap) -> Result<(), ApiErr> {
    let port = s.config().api.listen.port();
    let host = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ok_host = ["localhost", "127.0.0.1", "[::1]"]
        .iter()
        .any(|n| host == format!("{n}:{port}"));
    if !ok_host {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!("the Host header must be localhost:{port}, 127.0.0.1:{port} or [::1]:{port}"),
        ));
    }
    if h.contains_key(header::ORIGIN) {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            "requests from web pages are refused".into(),
        ));
    }
    let given = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !crate::token::same(given.trim().as_bytes(), s.token().as_bytes()) {
        return Err(ApiErr(
            StatusCode::UNAUTHORIZED,
            format!(
                "missing or wrong admin token (see {} in the data folder)",
                api::TOKEN_FILE
            ),
        ));
    }
    Ok(())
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
