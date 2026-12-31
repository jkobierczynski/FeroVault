// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The hudsucker handler: decides what to intercept, records, and shows
//! upstream errors.

use std::error::Error as StdError;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ferovault_store::Header;
use ferovault_urlnorm::canonical;
use hudsucker::hyper::header::{self, HeaderValue};
use hudsucker::hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hudsucker::rustls::server::ClientHello;
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};
use tokio::sync::oneshot;

use crate::ProxyConfig;
use crate::challenge;
use crate::recorder::{Recorded, Recorder};
use crate::strip;
use crate::tee::{Copied, Tee};

pub(crate) struct Shared {
    pub config: ProxyConfig,
    pub recorder: Arc<Recorder>,
}

/// One instance sees one request and its response.
#[derive(Clone)]
pub(crate) struct Handler {
    shared: Arc<Shared>,
    target: String,
    pending: Option<Arc<std::sync::Mutex<Option<Pending>>>>,
}

struct Pending {
    started_at: i64,
    method: String,
    url: String,
    headers: Vec<Header>,
    logged_in: bool,
    is_document: bool,
    referer: Option<String>,
    content_type: Option<String>,
    body: Option<oneshot::Receiver<Copied>>,
}

impl Handler {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            target: String::new(),
            pending: None,
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// A page load: fetch metadata says so, or (older clients) HTML is
/// accepted on a GET without fetch metadata.
fn is_document(method: &Method, h: &HeaderMap) -> bool {
    match header_str(h, "sec-fetch-dest") {
        Some(d) => d.eq_ignore_ascii_case("document") || d.eq_ignore_ascii_case("iframe"),
        None => {
            *method == Method::GET
                && header_str(h, "accept").is_some_and(|a| a.contains("text/html"))
        }
    }
}

fn absolute_url(req: &Request<Body>) -> Option<String> {
    let uri = req.uri();
    if uri.scheme().is_some() && uri.authority().is_some() {
        return Some(uri.to_string());
    }
    let host = header_str(req.headers(), "host")?;
    Some(format!(
        "http://{host}{}",
        uri.path_and_query().map(|p| p.as_str()).unwrap_or("/")
    ))
}

impl HttpHandler for Handler {
    async fn handle_request(
        &mut self,
        _ctx: &HttpContext,
        req: Request<Body>,
    ) -> RequestOrResponse {
        if req.method() == Method::CONNECT {
            return req.into();
        }
        let Some(url) = absolute_url(&req) else {
            return req.into();
        };
        self.target = url.clone();
        let Ok(c) = canonical(&url) else {
            return req.into();
        };
        if !self.shared.config.records(&c) {
            return req.into();
        }
        let (parts, body) = req.into_parts();
        let (headers, logged_in) = strip::request_headers(&parts.headers);
        let referer = header_str(&parts.headers, "referer")
            .and_then(|r| canonical(r).ok())
            .map(|r| r.as_str().to_owned());
        let has_body = !body_is_empty(&parts.headers, &parts.method);
        let (body, rx) = if has_body {
            let (b, rx) = Tee::wrap(body, self.shared.config.max_request_body);
            (b, Some(rx))
        } else {
            (body, None)
        };
        let pending = Pending {
            started_at: now_ms(),
            method: parts.method.to_string(),
            url: c.as_str().to_owned(),
            headers,
            logged_in,
            is_document: is_document(&parts.method, &parts.headers),
            referer,
            content_type: header_str(&parts.headers, "content-type").map(str::to_owned),
            body: rx,
        };
        self.pending = Some(Arc::new(std::sync::Mutex::new(Some(pending))));
        Request::from_parts(parts, body).into()
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        let Some(p) = self
            .pending
            .take()
            .and_then(|p| p.lock().unwrap_or_else(|e| e.into_inner()).take())
        else {
            return res;
        };
        let cfg = &self.shared.config;
        let recorder = self.shared.recorder.clone();
        let (parts, body) = res.into_parts();
        let (body, rx) = Tee::wrap(body, cfg.max_body);
        let status = parts.status.as_u16();
        let response_headers = strip::response_headers(&parts.headers);
        let content_type = header_str(&parts.headers, "content-type").map(str::to_owned);
        let content_encoding = header_str(&parts.headers, "content-encoding").map(str::to_owned);
        let cf_mitigated = header_str(&parts.headers, "cf-mitigated").map(str::to_owned);
        recorder.begin();
        tokio::spawn(async move {
            let request_copy = match p.body {
                Some(rx) => rx.await.unwrap_or(Copied::Incomplete),
                None => Copied::Complete(Vec::new()),
            };
            let (request_body, request_note) = match request_copy {
                Copied::Complete(b) if b.is_empty() => (None, None),
                Copied::Complete(b) => {
                    let (kept, had_password) = strip::request_body(p.content_type.as_deref(), &b);
                    let note = match (&kept, had_password) {
                        (None, true) => Some("request body not stored: password field".to_owned()),
                        (Some(_), true) => Some("password fields removed".to_owned()),
                        _ => None,
                    };
                    (kept, note)
                }
                Copied::TooLarge => (None, Some("request too large".to_owned())),
                Copied::Incomplete => (None, Some("request incomplete".to_owned())),
            };
            let had_password = request_note
                .as_deref()
                .is_some_and(|n| n.contains("password"));
            let response_body = rx.await.unwrap_or(Copied::Incomplete);
            let challenge = match (&response_body, p.is_document) {
                (Copied::Complete(b), true) => challenge::detect(
                    status,
                    content_type.as_deref(),
                    content_encoding.as_deref(),
                    cf_mitigated.as_deref(),
                    b,
                ),
                (_, true) => challenge::detect(
                    status,
                    content_type.as_deref(),
                    None,
                    cf_mitigated.as_deref(),
                    b"",
                ),
                _ => None,
            };
            recorder.add(Recorded {
                started_at: p.started_at,
                method: p.method,
                url: p.url,
                request_headers: p.headers,
                request_body,
                request_note,
                status,
                response_headers,
                response_body,
                is_document: p.is_document,
                referer: p.referer,
                logged_in: p.logged_in || had_password,
                challenge,
            });
        });
        Response::from_parts(parts, body)
    }

    async fn handle_error(
        &mut self,
        _ctx: &HttpContext,
        err: hudsucker::hyper_util::client::legacy::Error,
    ) -> Response<Body> {
        self.pending = None;
        error_page(&self.target, &err)
    }

    async fn should_intercept_connect(&mut self, _ctx: &HttpContext, req: &Request<Body>) -> bool {
        req.uri()
            .authority()
            .is_some_and(|a| self.shared.config.intercepts("https", a.as_str()))
    }

    async fn should_intercept_tls(&mut self, _ctx: &HttpContext, _hello: ClientHello<'_>) -> bool {
        true
    }

    async fn should_tunnel(
        &mut self,
        _ctx: &HttpContext,
        _req: &Request<Body>,
        _first: &[u8],
    ) -> bool {
        // Live mode: hosts that are not intercepted pass through untouched.
        // Offline and Time travel mode (step 1f) refuse here.
        true
    }
}

fn body_is_empty(h: &HeaderMap, m: &Method) -> bool {
    if h.contains_key(header::TRANSFER_ENCODING) {
        return false;
    }
    match h.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()) {
        Some(n) => n.trim() == "0",
        None => matches!(
            *m,
            Method::GET | Method::HEAD | Method::OPTIONS | Method::DELETE
        ),
    }
}

/// The page shown when the real server could not be reached or its
/// certificate was refused. It is never the site's content, and nothing is
/// recorded.
fn error_page(target: &str, err: &(dyn StdError + 'static)) -> Response<Body> {
    let mut chain = Vec::new();
    let mut e: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(x) = e {
        chain.push(x.to_string());
        e = x.source();
    }
    let text = chain.join(": ");
    let lower = text.to_ascii_lowercase();
    let cert = lower.contains("certificate") || lower.contains("unknownissuer");
    let (kind, title) = if cert {
        (
            "upstream-certificate",
            "The site's certificate was not accepted",
        )
    } else {
        ("upstream-unreachable", "The site could not be reached")
    };
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>FeroVault: {title}</title>\
         <h1>{title}</h1><p>FeroVault did not load <code>{}</code>.</p>\
         <p>Reason: <code>{}</code></p>\
         <p>This page comes from FeroVault, not from the site.</p>",
        escape(target),
        escape(&text)
    );
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-ferovault-error", HeaderValue::from_static(kind))
        .body(Body::from(html))
        .expect("valid response")
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
