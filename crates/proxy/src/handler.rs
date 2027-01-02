// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The hudsucker handler: decides what to intercept, replays, records, and
//! shows upstream errors.

use std::error::Error as StdError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ferovault_store::{Header, Store};
use ferovault_urlnorm::{CanonicalUrl, canonical};
use http_body_util::{BodyExt, Limited};
use hudsucker::hyper::header::{self, HeaderValue};
use hudsucker::hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hudsucker::rustls::server::ClientHello;
use hudsucker::{Body, HttpContext, HttpHandler, RequestOrResponse};
use tokio::sync::oneshot;

use crate::index::{Entry, ReplayIndex, RequestKeys, Tier};
use crate::recorder::{Recorded, Recorder};
use crate::replay::{self, Asked};
use crate::tee::{Copied, Kept, Spill, Tee};
use crate::{Mode, ProxyConfig, challenge, strip};
use ferovault_rules::RuleId;

/// Counts of how requests were answered, for tests and the console.
#[derive(Default)]
pub struct Counters {
    pub exact: AtomicU64,
    pub normalised: AtomicU64,
    pub site: AtomicU64,
    pub image_variant: AtomicU64,
    pub empty: AtomicU64,
    pub miss: AtomicU64,
    /// Requests, tunnels and WebSockets refused offline.
    pub refused: AtomicU64,
    /// Every attempt to reach a real server: upstream connections, tunnels
    /// and WebSocket upgrades passed on.
    pub upstream: Arc<AtomicU64>,
    /// Requests passed on without recording, because the free-space
    /// reserve stopped recording.
    pub reserve: AtomicU64,
}

impl Counters {
    fn tier(&self, t: Tier) {
        match t {
            Tier::Exact => &self.exact,
            Tier::Normalised => &self.normalised,
            Tier::Site => &self.site,
            Tier::ImageVariant => &self.image_variant,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) struct Shared {
    pub config: ProxyConfig,
    pub recorder: Arc<Recorder>,
    pub store: Store,
    pub index: Arc<ReplayIndex>,
    pub mode: RwLock<Mode>,
    pub counters: Counters,
    /// The crawler's token for this run (see [`CRAWLER_HEADER`]).
    pub crawler_token: String,
    /// The last missed URLs, newest last.
    pub misses: std::sync::Mutex<std::collections::VecDeque<String>>,
}

/// How many missed URLs are kept.
pub(crate) const MISSES_KEPT: usize = 100;

impl Shared {
    fn missed(&self, url: &str) {
        self.counters.miss.fetch_add(1, Ordering::Relaxed);
        let mut m = self.misses.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() == MISSES_KEPT {
            m.pop_front();
        }
        m.push_back(url.to_owned());
    }

    pub fn mode(&self) -> Mode {
        *self.mode.read().unwrap_or_else(|e| e.into_inner())
    }
}

/// One instance sees one request and its response.
#[derive(Clone)]
pub(crate) struct Handler {
    shared: Arc<Shared>,
    target: String,
    pending: Option<Arc<std::sync::Mutex<Option<Pending>>>>,
    /// Live with fallback: the archived answer, if there is one.
    fallback: Option<Arc<Fallback>>,
    /// The crawler asked for this request not to be recorded.
    no_record: bool,
    /// The crawler asked for this request to be recorded even without a
    /// rule: a page marked through the admin API, and its files.
    mark: bool,
    /// The request came from the crawler.
    crawler: bool,
}

struct Fallback {
    entry: Entry,
    tier: Tier,
    method: Method,
    headers: HeaderMap,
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
    /// The rule that archives the URL; None for a marked request no rule
    /// covers.
    rule: Option<RuleId>,
    /// Marked: kept whatever the rule's criteria say.
    marked: bool,
    /// Sent by the crawler (with its token).
    crawler: bool,
}

impl Handler {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self {
            shared,
            target: String::new(),
            pending: None,
            fallback: None,
            no_record: false,
            mark: false,
            crawler: false,
        }
    }
}

/// The header the crawler sends: `<token>`, or `<token> no-record` for
/// requests that must not be archived (robots.txt, dry-run samples), or
/// `<token> mark` for a page marked through the admin API and its files:
/// those are recorded even when no rule covers them. On a `CONNECT`,
/// `<token> mark` has the host decrypted even when no rule covers it
/// (never-intercept and tracker hosts still are not), for that connection
/// only. It is removed before the request goes anywhere. A wrong token is
/// ignored.
pub const CRAWLER_HEADER: &str = "x-ferovault-crawler";

/// Kinds of file the crawler may attach to a capture being recorded, with
/// `<token> attach=<kind>` on a `PUT` of the page URL. Such a request
/// never leaves the proxy.
pub const ATTACH_KINDS: [&str; 1] = ["screenshot"];

/// Largest attached file.
const MAX_ATTACH: usize = 64 << 20;

/// What the crawler header says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CrawlerFlags {
    /// The token was right.
    crawler: bool,
    no_record: bool,
    mark: bool,
    /// The kind of file to attach.
    attach: Option<&'static str>,
}

fn crawler_flags(h: &HeaderMap, token: &str) -> CrawlerFlags {
    let mut f = CrawlerFlags::default();
    for v in h.get_all(CRAWLER_HEADER) {
        let mut parts = v.to_str().unwrap_or("").split_ascii_whitespace();
        if parts.next() == Some(token) {
            f.crawler = true;
            for p in parts {
                f.no_record |= p == "no-record";
                f.mark |= p == "mark";
                if let Some(k) = p.strip_prefix("attach=") {
                    f.attach = ATTACH_KINDS.iter().copied().find(|a| *a == k);
                }
            }
        }
    }
    f
}

/// Read and remove the crawler header.
fn take_crawler_header(h: &mut HeaderMap, token: &str) -> CrawlerFlags {
    let f = crawler_flags(h, token);
    h.remove(CRAWLER_HEADER);
    f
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

/// A request for an image: fetch metadata, `Accept`, or the file name.
fn is_image(url: &CanonicalUrl, h: &HeaderMap) -> bool {
    if let Some(d) = header_str(h, "sec-fetch-dest") {
        return d.eq_ignore_ascii_case("image");
    }
    if header_str(h, "accept").is_some_and(|a| a.trim_start().starts_with("image/")) {
        return true;
    }
    let p = url.path().to_ascii_lowercase();
    [".jpg", ".jpeg", ".png", ".webp", ".avif", ".gif", ".svg"]
        .iter()
        .any(|e| p.ends_with(e))
}

fn is_websocket(h: &HeaderMap) -> bool {
    header_str(h, "upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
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

/// Read a request body for matching, up to `limit` bytes. None: too large
/// or failed.
async fn read_body(body: Body, limit: usize) -> Option<Bytes> {
    Limited::new(body, limit)
        .collect()
        .await
        .ok()
        .map(|c| c.to_bytes())
}

impl Handler {
    /// Look the request up in the archive.
    fn lookup(
        &self,
        method: &Method,
        url: &CanonicalUrl,
        h: &HeaderMap,
        body: &[u8],
    ) -> Option<(Entry, Tier)> {
        let cfg = &self.shared.config;
        let keys = RequestKeys::new(
            cfg,
            method.as_str(),
            url,
            header_str(h, "content-type"),
            if body.is_empty() { None } else { Some(body) },
        );
        let store = &self.shared.store;
        self.shared.index.find(
            &keys,
            header_str(h, "range"),
            is_image(url, h),
            self.shared.mode().as_of(),
            &|id| store.is_replayable(id),
        )
    }

    async fn serve(
        &self,
        entry: Entry,
        tier: Tier,
        method: Method,
        headers: HeaderMap,
    ) -> Response<Body> {
        let s = self.shared.clone();
        s.counters.tier(tier);
        let mode = s.mode();
        let freeze = mode.is_offline()
            && canonical(&entry.url)
                .ok()
                .and_then(|u| s.config.site_rule(&u).and_then(|(_, r)| r.freeze_clock))
                .unwrap_or(s.config.freeze_clock);
        let store = s.store.clone();
        let page_view = is_document(&method, &headers);
        tokio::task::spawn_blocking(move || {
            let asked = Asked {
                method: &method,
                headers: &headers,
            };
            // A page opened from the archive: cleanup removes the least
            // recently viewed captures last.
            if page_view && let Err(e) = store.note_view(entry.capture, now_ms()) {
                tracing::warn!(error = %e, "view not noted");
            }
            replay::from_entry(&store, &entry, tier, &asked, freeze)
        })
        .await
        .unwrap_or_else(|_| {
            replay::plain(StatusCode::INTERNAL_SERVER_ERROR, "replay failed", "error")
        })
    }

    /// Offline and Time travel: answer from the archive, or with an empty
    /// answer or "not archived". Never passes anything on.
    async fn offline(&mut self, req: Request<Body>, url: CanonicalUrl) -> RequestOrResponse {
        let s = self.shared.clone();
        let (parts, body) = req.into_parts();
        if is_websocket(&parts.headers) {
            s.counters.refused.fetch_add(1, Ordering::Relaxed);
            return replay::plain(
                StatusCode::FORBIDDEN,
                "FeroVault is offline: WebSocket refused",
                "refused",
            )
            .into();
        }
        let body = if body_is_empty(&parts.headers, &parts.method) {
            Some(Bytes::new())
        } else {
            read_body(body, s.config.max_request_body).await
        };
        if let Some(b) = &body
            && let Some((e, t)) = self.lookup(&parts.method, &url, &parts.headers, b)
        {
            return self.serve(e, t, parts.method, parts.headers).await.into();
        }
        let asked = Asked {
            method: &parts.method,
            headers: &parts.headers,
        };
        if let Some(r) = replay::empty(&asked, s.config.trackers.contains(url.host())) {
            s.counters.empty.fetch_add(1, Ordering::Relaxed);
            return r.into();
        }
        s.missed(url.as_str());
        replay::not_archived(url.as_str(), is_document(&parts.method, &parts.headers)).into()
    }

    /// Set up recording of a request that goes upstream.
    fn record(
        &mut self,
        parts: &hudsucker::hyper::http::request::Parts,
        body: Body,
        url: &CanonicalUrl,
        rule: Option<RuleId>,
    ) -> Body {
        let (headers, logged_in) = strip::request_headers(&parts.headers);
        let referer = header_str(&parts.headers, "referer")
            .and_then(|r| canonical(r).ok())
            .map(|r| r.as_str().to_owned());
        let (body, rx) = if body_is_empty(&parts.headers, &parts.method) {
            (body, None)
        } else {
            let (b, rx) = Tee::wrap(body, self.shared.config.max_request_body as u64, None);
            (b, Some(rx))
        };
        let pending = Pending {
            started_at: now_ms(),
            method: parts.method.to_string(),
            url: url.as_str().to_owned(),
            headers,
            logged_in,
            is_document: is_document(&parts.method, &parts.headers),
            rule,
            marked: self.mark,
            crawler: self.crawler,
            referer,
            content_type: header_str(&parts.headers, "content-type").map(str::to_owned),
            body: rx,
        };
        self.pending = Some(Arc::new(std::sync::Mutex::new(Some(pending))));
        body
    }

    /// Send the request upstream (live), recording it if a rule says so.
    fn forward(
        &mut self,
        parts: hudsucker::hyper::http::request::Parts,
        body: Body,
        url: &CanonicalUrl,
    ) -> RequestOrResponse {
        if is_websocket(&parts.headers) {
            self.shared
                .counters
                .upstream
                .fetch_add(1, Ordering::Relaxed);
        }
        let rule = if self.shared.mode().records() && !self.no_record {
            self.shared.config.records(url)
        } else {
            None
        };
        let marked = self.mark
            && !self.no_record
            && self.shared.mode().records()
            && self.shared.config.may_mark(url);
        let wanted = rule.is_some() || marked;
        // The free-space reserve: the page still loads, it is not kept.
        let body = if wanted && self.shared.store.recording() {
            self.record(&parts, body, url, rule)
        } else {
            if wanted {
                self.shared.counters.reserve.fetch_add(1, Ordering::Relaxed);
            }
            body
        };
        Request::from_parts(parts, body).into()
    }
}

impl HttpHandler for Handler {
    async fn handle_request(
        &mut self,
        _ctx: &HttpContext,
        mut req: Request<Body>,
    ) -> RequestOrResponse {
        let mode = self.shared.mode();
        if req.method() == Method::CONNECT {
            return req.into();
        }
        let f = take_crawler_header(req.headers_mut(), &self.shared.crawler_token);
        (self.crawler, self.no_record, self.mark) = (f.crawler, f.no_record, f.mark);
        let attach = f.attach;
        let url = absolute_url(&req).and_then(|u| canonical(&u).ok());
        if let (Some(kind), Some(url)) = (attach, &url)
            && req.method() == Method::PUT
        {
            let Some(data) = read_body(req.into_body(), MAX_ATTACH).await else {
                return replay::plain(StatusCode::PAYLOAD_TOO_LARGE, "too large", "attach").into();
            };
            return if self
                .shared
                .recorder
                .attach(url.as_str(), kind, data.to_vec())
            {
                replay::plain(StatusCode::NO_CONTENT, "", "attach").into()
            } else {
                replay::plain(StatusCode::CONFLICT, "no open capture", "attach").into()
            };
        }
        let Some(url) = url else {
            if mode.is_offline() {
                self.shared.counters.refused.fetch_add(1, Ordering::Relaxed);
                return replay::plain(StatusCode::BAD_REQUEST, "FeroVault is offline", "refused")
                    .into();
            }
            return req.into();
        };
        self.target = url.as_str().to_owned();
        match mode {
            Mode::Offline | Mode::TimeTravel(_) => self.offline(req, url).await,
            Mode::Live => {
                let (parts, body) = req.into_parts();
                self.forward(parts, body, &url)
            }
            Mode::ArchiveFirst | Mode::LiveWithFallback => {
                let (parts, body) = req.into_parts();
                if is_websocket(&parts.headers) {
                    return self.forward(parts, body, &url);
                }
                // Only a body known to fit is read for matching. A larger one,
                // or one of unknown length, goes live untouched: the live
                // site must get the request whatever the archive holds.
                let fits = body_is_empty(&parts.headers, &parts.method)
                    || content_length(&parts.headers)
                        .is_some_and(|n| n <= self.shared.config.max_request_body as u64);
                if !fits {
                    return self.forward(parts, body, &url);
                }
                let Some(bytes) = read_body(body, self.shared.config.max_request_body).await else {
                    return replay::plain(
                        StatusCode::BAD_REQUEST,
                        "request body incomplete",
                        "error",
                    )
                    .into();
                };
                let found = self.lookup(&parts.method, &url, &parts.headers, &bytes);
                if mode == Mode::ArchiveFirst
                    && let Some((e, t)) = found
                {
                    return self.serve(e, t, parts.method, parts.headers).await.into();
                }
                if let Some((entry, tier)) = found {
                    self.fallback = Some(Arc::new(Fallback {
                        entry,
                        tier,
                        method: parts.method.clone(),
                        headers: parts.headers.clone(),
                    }));
                }
                self.forward(parts, Body::from(bytes), &url)
            }
        }
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        // Live with fallback: 404 and 410 give way to the archived copy.
        if matches!(res.status().as_u16(), 404 | 410)
            && let Some(f) = self.fallback.take()
        {
            self.pending = None;
            return self
                .serve(f.entry.clone(), f.tier, f.method.clone(), f.headers.clone())
                .await;
        }
        let Some(p) = self
            .pending
            .take()
            .and_then(|p| p.lock().unwrap_or_else(|e| e.into_inner()).take())
        else {
            return res;
        };
        // The crawler backs off and asks again; its 429 and 503 answers
        // are not pages. Its 304 answers mean "unchanged since the last
        // capture": there is nothing new to keep.
        if p.crawler && matches!(res.status().as_u16(), 304 | 429 | 503) {
            return res;
        }
        let cfg = &self.shared.config;
        let recorder = self.shared.recorder.clone();
        let (parts, body) = res.into_parts();
        let spill = Spill {
            store: self.shared.store.clone(),
            at: cfg.spill_body_at,
        };
        let (body, rx) = Tee::wrap(body, cfg.max_body, Some(spill));
        let status = parts.status.as_u16();
        let response_headers = strip::response_headers(&parts.headers);
        let content_type = header_str(&parts.headers, "content-type").map(str::to_owned);
        let content_encoding = header_str(&parts.headers, "content-encoding").map(str::to_owned);
        let cf_mitigated = header_str(&parts.headers, "cf-mitigated").map(str::to_owned);
        recorder.begin();
        tokio::spawn(async move {
            let request_copy = match p.body {
                Some(rx) => rx.await.unwrap_or(Copied::Incomplete),
                None => Copied::Complete(Kept::memory(Vec::new())),
            };
            let (request_body, request_note) = match request_copy {
                Copied::Complete(k) if k.is_empty() => (None, None),
                Copied::Complete(Kept { head: b, .. }) => {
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
                (Copied::Complete(k), true) => challenge::detect(
                    status,
                    content_type.as_deref(),
                    content_encoding.as_deref(),
                    cf_mitigated.as_deref(),
                    &k.head,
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
                rule: p.rule,
                marked: p.marked,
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
        // Live with fallback: an unreachable site gives way to the archive.
        if let Some(f) = self.fallback.take() {
            return self
                .serve(f.entry.clone(), f.tier, f.method.clone(), f.headers.clone())
                .await;
        }
        error_page(&self.target, &err)
    }

    async fn should_intercept_connect(&mut self, _ctx: &HttpContext, req: &Request<Body>) -> bool {
        let Some(a) = req.uri().authority() else {
            return false;
        };
        let s = &self.shared;
        let archived =
            canonical(&format!("https://{a}/")).is_ok_and(|u| s.index.has_host(&u.authority()));
        if s.config.intercepts(s.mode(), "https", a.as_str(), archived) {
            return true;
        }
        // A marked page and its files: this connection only.
        crawler_flags(req.headers(), &s.crawler_token).mark
            && s.mode().records()
            && canonical(&format!("https://{a}/")).is_ok_and(|u| s.config.may_mark(&u))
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
        // Offline and Time travel: nothing leaves, whatever the protocol.
        if self.shared.mode().is_offline() {
            self.shared.counters.refused.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.shared
            .counters
            .upstream
            .fetch_add(1, Ordering::Relaxed);
        true
    }
}

fn content_length(h: &HeaderMap) -> Option<u64> {
    if h.contains_key(header::TRANSFER_ENCODING) {
        return None;
    }
    h.get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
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
