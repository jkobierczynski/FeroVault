// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Throwaway replay spike for FeroVault (docs/PLAN.md step 0b).
//!
//! `fv-spike record STORE PORT` intercepts every HTTPS connection, forwards
//! it, and stores each exchange in STORE (bodies by BLAKE3 hash, one JSON
//! line per exchange in `index.jsonl`).
//!
//! `fv-spike replay STORE PORT [--freeze]` answers only from STORE and
//! never forwards anything. Every request is logged to `replay.jsonl` with
//! the matching tier that answered it, or `miss`. `--freeze` injects a
//! script into HTML pages that freezes `Date` and `Math.random` to the
//! capture time.
//!
//! This is spike code: no tests, no error recovery, no security.

use bytes::Bytes;
use http_body_util::BodyExt;
use hudsucker::{
    Body, HttpContext, HttpHandler, Proxy, RequestOrResponse, WebSocketContext, WebSocketHandler,
    certificate_authority::RcgenAuthority,
    decode_response,
    hyper::{Method, Request, Response, StatusCode, header::HeaderValue},
    rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose},
    rustls::crypto::aws_lc_rs,
    tokio_tungstenite::tungstenite::Message,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// How long a body may take to arrive before the exchange is given up.
/// Long polls and event streams never finish, so they hit this.
const BODY_TIMEOUT: Duration = Duration::from_secs(20);

/// Hop-by-hop and framing headers that must not be replayed as stored.
const DROP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "alt-svc",
];

/// Query parameters ignored by the normalised tier.
const IGNORED_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "_ga",
    "_gl",
    "yclid",
    "igshid",
    "ref_src",
    "cb",
    "cachebuster",
    "cache_bust",
    "_",
    "nocache",
    "rnd",
    "rand",
    "random",
    "t",
    "ts",
    "timestamp",
    "_t",
    "__cb",
    "v_",
    "_rnd",
];

#[derive(Serialize, Deserialize, Clone)]
struct Entry {
    time_ms: u128,
    method: String,
    url: String,
    req_body: Option<String>,
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    size: usize,
}

enum Mode {
    Record,
    Replay { freeze: bool },
}

struct Shared {
    store: PathBuf,
    mode: Mode,
    log: Mutex<File>,
    index: Mutex<File>,
    exact: HashMap<(String, String, Option<String>), Entry>,
    norm: HashMap<(String, String), Entry>,
    path: HashMap<(String, String), Vec<Entry>>,
    forwarded_in_replay: AtomicU64,
}

#[derive(Clone)]
struct Handler {
    shared: Arc<Shared>,
    pending: Option<(String, String, Option<String>)>,
}

fn is_websocket(req: &Request<Body>) -> bool {
    req.headers()
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn rand_suffix() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

fn hash(b: &[u8]) -> String {
    blake3::hash(b).to_hex().to_string()
}

/// Normalised URL: no fragment, ignored parameters removed, the rest sorted.
fn normalise(u: &str) -> String {
    let Ok(mut url) = url::Url::parse(u) else {
        return u.to_string();
    };
    url.set_fragment(None);
    let mut q: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| {
            let k = k.to_ascii_lowercase();
            !k.starts_with("utm_") && !IGNORED_PARAMS.contains(&k.as_str())
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    q.sort();
    if q.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(q);
    }
    url.to_string()
}

/// URL without its query string.
fn path_only(u: &str) -> String {
    match url::Url::parse(u) {
        Ok(mut url) => {
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => u.to_string(),
    }
}

fn query_pairs(u: &str) -> Vec<(String, String)> {
    url::Url::parse(u)
        .map(|url| {
            url.query_pairs()
                .map(|(k, v)| (k.into(), v.into()))
                .collect()
        })
        .unwrap_or_default()
}

async fn collect(body: Body) -> Option<Bytes> {
    match tokio::time::timeout(BODY_TIMEOUT, body.collect()).await {
        Ok(Ok(c)) => Some(c.to_bytes()),
        _ => None,
    }
}

impl Shared {
    fn log(&self, v: serde_json::Value) {
        let line = format!("{v}\n");
        self.log.lock().unwrap().write_all(line.as_bytes()).unwrap();
    }

    fn put_blob(&self, b: &[u8]) -> String {
        let h = hash(b);
        let p = self.store.join("blobs").join(&h);
        if !p.exists() {
            // Write then rename, so a concurrent reader never sees half a blob.
            let tmp = p.with_extension(format!("tmp{}", rand_suffix()));
            fs::write(&tmp, b).unwrap();
            fs::rename(&tmp, &p).unwrap();
        }
        h
    }

    fn lookup(
        &self,
        method: &str,
        url: &str,
        body: &Option<String>,
    ) -> Option<(&'static str, &Entry)> {
        let m = method.to_string();
        if let Some(e) = self.exact.get(&(m.clone(), url.to_string(), body.clone())) {
            return Some(("exact", e));
        }
        if let Some(e) = self.norm.get(&(m.clone(), normalise(url))) {
            return Some((
                if body.is_some() {
                    "body-ignored"
                } else {
                    "normalised"
                },
                e,
            ));
        }
        let cands = self.path.get(&(m, path_only(url)))?;
        let want = query_pairs(url);
        let best = cands.iter().max_by_key(|e| {
            let have = query_pairs(&e.url);
            want.iter().filter(|p| have.contains(p)).count()
        })?;
        Some(("path-only", best))
    }
}

fn freeze_script(t: u128) -> String {
    format!(
        "<script>(()=>{{const T={t},p0=performance.now(),D=Date;\
class F extends D{{constructor(...a){{if(a.length)super(...a);else super(T+performance.now()-p0)}}\
static now(){{return T+performance.now()-p0}}}}\
window.Date=F;let s={seed};Math.random=()=>{{s|=0;s=s+0x6D2B79F5|0;let x=Math.imul(s^s>>>15,1|s);\
x=x+Math.imul(x^x>>>7,61|x)^x;return((x^x>>>14)>>>0)/4294967296}}}})();</script>",
        seed = (t % 2_147_483_647) as u64
    )
}

impl Handler {
    async fn replay(&self, req: Request<Body>, freeze: bool) -> RequestOrResponse {
        let s = &self.shared;
        let method = req.method().to_string();
        let url = req.uri().to_string();
        if is_websocket(&req) {
            s.log(serde_json::json!({"url": url, "tier": "websocket-blocked"}));
            return status(StatusCode::BAD_GATEWAY, "spike: websocket blocked offline");
        }
        let body = collect(req.into_body()).await.unwrap_or_default();
        let bh = (!body.is_empty()).then(|| hash(&body));
        let Some((tier, e)) = s.lookup(&method, &url, &bh) else {
            s.log(serde_json::json!({"method": method, "url": url, "tier": "miss"}));
            let mut r = status(StatusCode::NOT_FOUND, "spike: not archived");
            if let RequestOrResponse::Response(r) = &mut r {
                r.headers_mut()
                    .insert("x-spike-miss", HeaderValue::from_static("1"));
            }
            return r;
        };
        s.log(serde_json::json!({"method": method, "url": url, "tier": tier, "from": e.url}));
        let blob = fs::read(s.store.join("blobs").join(&e.body)).unwrap_or_default();
        let mut b = Response::builder().status(e.status);
        for (k, v) in &e.headers {
            if DROP_HEADERS.contains(&k.as_str()) {
                continue;
            }
            b = b.header(k, v);
        }
        b = b.header("x-spike-tier", tier);
        let mut res = match b.body(Body::from(blob)) {
            Ok(r) => r,
            Err(_) => return status(StatusCode::INTERNAL_SERVER_ERROR, "bad stored headers"),
        };
        let is_html = res
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/html"));
        if freeze && is_html && e.status == 200 {
            res = inject(res, e.time_ms).await;
        }
        RequestOrResponse::Response(res)
    }
}

/// Decode an HTML response and put the clock-freezing script first.
async fn inject(res: Response<Body>, t: u128) -> Response<Body> {
    let Ok(res) = decode_response(res) else {
        return status_res(StatusCode::INTERNAL_SERVER_ERROR, "decode failed");
    };
    let (mut parts, body) = res.into_parts();
    let html = collect(body).await.unwrap_or_default();
    let script = freeze_script(t);
    let text = String::from_utf8_lossy(&html);
    let lower = text.to_ascii_lowercase();
    let out = match lower
        .find("<head")
        .and_then(|i| lower[i..].find('>').map(|j| i + j + 1))
    {
        Some(at) => format!("{}{}{}", &text[..at], script, &text[at..]),
        None => format!("{script}{text}"),
    };
    // An inline script needs the page's CSP out of the way.
    parts.headers.remove("content-security-policy");
    parts.headers.remove("content-encoding");
    Response::from_parts(parts, Body::from(out))
}

fn status_res(code: StatusCode, msg: &'static str) -> Response<Body> {
    Response::builder()
        .status(code)
        .header("content-type", "text/plain")
        .body(Body::from(msg))
        .unwrap()
}

fn status(code: StatusCode, msg: &'static str) -> RequestOrResponse {
    RequestOrResponse::Response(status_res(code, msg))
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
        if let Mode::Replay { freeze } = self.shared.mode {
            return self.replay(req, freeze).await;
        }
        let url = req.uri().to_string();
        if is_websocket(&req) {
            self.shared
                .log(serde_json::json!({"url": url, "event": "websocket"}));
            return req.into();
        }
        let (parts, body) = req.into_parts();
        let Some(body) = collect(body).await else {
            return status(StatusCode::GATEWAY_TIMEOUT, "spike: request body timeout");
        };
        let bh = (!body.is_empty()).then(|| self.shared.put_blob(&body));
        self.pending = Some((parts.method.to_string(), url, bh));
        Request::from_parts(parts, Body::from(body)).into()
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        let s = &self.shared;
        if let Mode::Replay { .. } = s.mode {
            s.forwarded_in_replay.fetch_add(1, Ordering::Relaxed);
            s.log(serde_json::json!({"event": "LEAK: forwarded in replay"}));
            return status_res(StatusCode::BAD_GATEWAY, "leak");
        }
        let Some((method, url, req_body)) = self.pending.take() else {
            return res;
        };
        let (mut parts, body) = res.into_parts();
        let Some(body) = collect(body).await else {
            s.log(serde_json::json!({"url": url, "event": "response body timeout"}));
            return status_res(StatusCode::GATEWAY_TIMEOUT, "spike: response body timeout");
        };
        let headers = parts
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let e = Entry {
            time_ms: now_ms(),
            method,
            url,
            req_body,
            status: parts.status.as_u16(),
            headers,
            body: s.put_blob(&body),
            size: body.len(),
        };
        {
            // One write per line under a lock: concurrent appends interleave.
            let mut line = serde_json::to_string(&e).unwrap();
            line.push('\n');
            s.index.lock().unwrap().write_all(line.as_bytes()).unwrap();
        }
        parts.headers.remove("transfer-encoding");
        Response::from_parts(parts, Body::from(body))
    }
}

impl WebSocketHandler for Handler {
    async fn handle_message(&mut self, ctx: &WebSocketContext, msg: Message) -> Option<Message> {
        let dir = match ctx {
            WebSocketContext::ClientToServer { .. } => "out",
            _ => "in",
        };
        self.shared
            .log(serde_json::json!({"event": "ws-message", "dir": dir, "len": msg.len()}));
        Some(msg)
    }
}

fn load_ca(root: &Path) -> RcgenAuthority {
    let (kp, cp) = (root.join("ca.key"), root.join("ca.pem"));
    if !cp.exists() {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::default();
        p.distinguished_name
            .push(DnType::CommonName, "FeroVault spike CA");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = p.self_signed(&key).unwrap();
        fs::write(&cp, cert.pem()).unwrap();
        fs::write(&kp, key.serialize_pem()).unwrap();
    }
    let key = KeyPair::from_pem(&fs::read_to_string(kp).unwrap()).unwrap();
    let issuer = Issuer::from_ca_cert_pem(&fs::read_to_string(cp).unwrap(), key).unwrap();
    RcgenAuthority::new(issuer, 1_000, aws_lc_rs::default_provider())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .init();
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: fv-spike record|replay STORE PORT [--freeze]");
        std::process::exit(2);
    }
    let store = PathBuf::from(&args[2]);
    let port: u16 = args[3].parse().unwrap();
    let mode = match args[1].as_str() {
        "record" => Mode::Record,
        "replay" => Mode::Replay {
            freeze: args.iter().any(|a| a == "--freeze"),
        },
        _ => panic!("mode"),
    };
    fs::create_dir_all(store.join("blobs")).unwrap();
    let ca_root = store.parent().unwrap_or(Path::new(".")).to_path_buf();
    let ca = load_ca(&ca_root);

    let (mut exact, mut norm, mut path) = (HashMap::new(), HashMap::new(), HashMap::new());
    if let Mode::Replay { .. } = mode {
        let f = File::open(store.join("index.jsonl")).expect("index.jsonl");
        for line in BufReader::new(f).lines() {
            let e: Entry = serde_json::from_str(&line.unwrap()).unwrap();
            // Later captures win.
            exact.insert(
                (e.method.clone(), e.url.clone(), e.req_body.clone()),
                e.clone(),
            );
            norm.insert((e.method.clone(), normalise(&e.url)), e.clone());
            path.entry((e.method.clone(), path_only(&e.url)))
                .or_insert_with(Vec::new)
                .push(e);
        }
    }
    let log_name = match mode {
        Mode::Record => "record.jsonl",
        Mode::Replay { freeze: false } => "replay.jsonl",
        Mode::Replay { freeze: true } => "replay-freeze.jsonl",
    };
    let shared = Arc::new(Shared {
        log: Mutex::new(File::create(store.join(log_name)).unwrap()),
        index: Mutex::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(store.join("index.jsonl"))
                .unwrap(),
        ),
        store,
        mode,
        exact,
        norm,
        path,
        forwarded_in_replay: AtomicU64::new(0),
    });
    let handler = Handler {
        shared,
        pending: None,
    };
    let proxy = Proxy::builder()
        .with_addr(SocketAddr::from(([127, 0, 0, 1], port)))
        .with_ca(ca)
        .with_rustls_connector(aws_lc_rs::default_provider())
        .with_http_handler(handler.clone())
        .with_websocket_handler(handler)
        .with_graceful_shutdown(async {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        })
        .build()
        .expect("proxy");
    eprintln!("fv-spike listening on 127.0.0.1:{port}");
    proxy.start().await.expect("proxy run");
}
