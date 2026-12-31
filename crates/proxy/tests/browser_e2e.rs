// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The step 1f end-to-end test with a real browser: a page is recorded
//! through the proxy, then replayed in Offline mode at a different device
//! pixel ratio. CI runs the replay inside a network namespace with no
//! network at all (ci/replay-e2e.sh); here the site keeps running and
//! counts connections, so a leak would also show.
//!
//! Runs only with `FEROVAULT_E2E=1`. Chrome comes from `CHROME` or the
//! usual paths.

mod common;
use common::*;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const PAGE: &str = r#"<!doctype html><html><head><title>E2E</title><link rel=stylesheet href=/style.css></head>
<body><h1 id=t>archived page</h1>
<img id=im srcset="/img/photo-400.png?w=400 1x, /img/photo-800.png?w=800 2x" src="/img/photo-400.png?w=400">
<div id=r></div><script src=/app.js></script></body></html>"#;

const APP: &str = r#"const r=document.getElementById('r');
const out=(k,v)=>r.setAttribute('data-'+k,String(v));
out('now',Date.now());
navigator.sendBeacon('/beacon','x');
fetch('/data.json').then(x=>x.json()).then(j=>out('data',j.v)).catch(()=>out('data','error'));
try{const ws=new WebSocket('wss://'+location.host+'/ws');ws.onerror=()=>out('ws','error');ws.onopen=()=>out('ws','open')}catch(e){out('ws','throw')}
window.addEventListener('load',()=>out('img',document.getElementById('im').naturalWidth));"#;

/// A grey PNG `w` pixels wide and 4 high.
fn png(w: u32) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut crc = flate2::Crc::new();
        crc.update(kind);
        crc.update(data);
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc.sum().to_be_bytes());
    }
    let h = 4u32;
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
    let mut raw = Vec::new();
    for _ in 0..h {
        raw.push(0);
        raw.extend(std::iter::repeat_n(128u8, w as usize));
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&raw).unwrap();
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z.finish().unwrap());
    chunk(&mut out, b"IEND", b"");
    out
}

fn route() -> Route {
    Arc::new(|r: &Req| {
        let (ct, body): (&str, Vec<u8>) = match r.path.split('?').next().unwrap_or("") {
            "/page.html" => ("text/html", PAGE.into()),
            "/style.css" => ("text/css", b"h1{color:#333}".to_vec()),
            "/app.js" => ("text/javascript", APP.into()),
            "/data.json" => ("application/json", br#"{"v":"hello"}"#.to_vec()),
            "/img/photo-400.png" => ("image/png", png(400)),
            "/img/photo-800.png" => ("image/png", png(800)),
            "/beacon" => {
                return Resp::Full {
                    status: 204,
                    headers: vec![],
                    body: vec![],
                };
            }
            _ => {
                return Resp::Full {
                    status: 404,
                    headers: vec![],
                    body: vec![],
                };
            }
        };
        Resp::Full {
            status: 200,
            headers: vec![("content-type", ct.into())],
            body,
        }
    })
}

fn find_chrome() -> Option<PathBuf> {
    if let Some(c) = std::env::var_os("CHROME") {
        return Some(c.into());
    }
    let path = std::env::var_os("PATH")?;
    for name in [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
    ] {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// SPKI hash of the proxy's leaves (they share one key), for Chrome's
/// `--ignore-certificate-errors-spki-list`: Chrome then accepts the proxy's
/// leaves without installing the CA, and still checks everything else.
fn spki_hash(leaves: &LeafCache) -> String {
    let leaf = leaves.get("localhost").unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&leaf.chain[0]).unwrap();
    let d = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        cert.tbs_certificate.subject_pki.raw,
    );
    b64(d.as_ref())
}

/// Load `url` in headless Chrome through the proxy and return the DOM.
fn chrome(chrome: &PathBuf, proxy: SocketAddr, spki: &str, dpr: u32, url: &str) -> String {
    let profile = tempfile::tempdir().unwrap();
    let out = Command::new(chrome)
        .args([
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-extensions",
            &format!("--user-data-dir={}", profile.path().display()),
            &format!("--proxy-server=http://{proxy}"),
            // Chrome skips the proxy for loopback names unless told not to.
            "--proxy-bypass-list=<-loopback>",
            &format!("--ignore-certificate-errors-spki-list={spki}"),
            &format!("--force-device-scale-factor={dpr}"),
            "--window-size=800,600",
            "--virtual-time-budget=10000",
            "--dump-dom",
            url,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("Chrome runs");
    let dom = String::from_utf8_lossy(&out.stdout).into_owned();
    if !dom.contains("archived page") {
        eprintln!("chrome stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    }
    dom
}

fn attr(dom: &str, name: &str) -> Option<String> {
    let key = format!("data-{name}=\"");
    let i = dom.find(&key)? + key.len();
    Some(dom[i..].split('"').next()?.to_owned())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// The DOM after loading `url` through `proxy`.
async fn load(proxy: &RunningProxy, leaves: &LeafCache, dpr: u32, url: &str) -> String {
    let (b, p, s, u) = (
        find_chrome().expect("FEROVAULT_E2E is set but no Chrome was found; set CHROME"),
        proxy.addr(),
        spki_hash(leaves),
        url.to_owned(),
    );
    tokio::task::spawn_blocking(move || chrome(&b, p, &s, dpr, &u))
        .await
        .unwrap()
}

fn proxy_config(roots: Vec<rustls::pki_types::CertificateDer<'static>>, mode: Mode) -> ProxyConfig {
    ProxyConfig {
        record: vec![Pattern::parse("localhost:*").unwrap()],
        upstream: Upstream::Roots(roots),
        page_idle: Duration::from_secs(60),
        mode,
        ..Default::default()
    }
}

/// Record the page at DPR 1 into `dir/store`; write the URL and the time
/// span to `dir/recorded`. Returns the site, which keeps running.
async fn record(dir: &std::path::Path) -> Site {
    let public = ca("public");
    let site = site(public.clone(), route()).await;
    let store = Store::open(dir.join("store")).unwrap();
    let leaves = Arc::new(LeafCache::new(ca("interception"), LeafOptions::default()).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = proxy_config(vec![public.cert().der().clone()], Mode::Live);
    let proxy = RunningProxy::start(cfg, leaves.clone(), store.clone(), l)
        .await
        .unwrap();
    let url = format!("https://localhost:{}/page.html", site.port);
    let t0 = now_ms();
    let dom = load(&proxy, &leaves, 1, &url).await;
    let t1 = now_ms();
    assert!(dom.contains("archived page"), "record: {dom}");
    assert_eq!(
        attr(&dom, "data").as_deref(),
        Some("hello"),
        "record: {dom}"
    );
    assert_eq!(attr(&dom, "img").as_deref(), Some("400"), "record: {dom}");
    proxy.flush(Duration::from_secs(5)).await;
    proxy.shutdown().await;
    let recorded: Vec<String> = store
        .captures()
        .unwrap()
        .iter()
        .flat_map(|c| store.manifest(c.id).unwrap().exchanges)
        .map(|e| e.url)
        .collect();
    for want in [
        "/page.html",
        "/style.css",
        "/app.js",
        "/data.json",
        "/img/photo-400.png?w=400",
    ] {
        assert!(
            recorded.iter().any(|u| u.ends_with(want)),
            "{want} not recorded: {recorded:?}"
        );
    }
    assert!(
        !recorded.iter().any(|u| u.contains("photo-800")),
        "800 should not be recorded at DPR 1"
    );
    std::fs::write(dir.join("recorded"), format!("{url}\n{t0}\n{t1}\n")).unwrap();
    site
}

/// Replay offline at DPR 2 from `dir/store`. `site` is the recording site
/// when it still runs (one-process mode), to count connections to it.
async fn replay(dir: &std::path::Path, site: Option<&Site>) {
    let rec = std::fs::read_to_string(dir.join("recorded")).unwrap();
    let mut lines = rec.lines();
    let url = lines.next().unwrap().to_owned();
    let t0: i64 = lines.next().unwrap().parse().unwrap();
    let t1: i64 = lines.next().unwrap().parse().unwrap();
    // In one-process mode the recording proxy's connection tasks may hold
    // the store for a moment after shutdown.
    let deadline = Instant::now() + Duration::from_secs(5);
    let store = loop {
        match Store::open(dir.join("store")) {
            Err(ferovault_store::Error::Locked(_)) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            r => break r.unwrap(),
        }
    };
    // A new interception CA: the browser profile is new too.
    let leaves = Arc::new(LeafCache::new(ca("interception"), LeafOptions::default()).unwrap());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = RunningProxy::start(
        proxy_config(Vec::new(), Mode::Offline),
        leaves.clone(),
        store,
        l,
    )
    .await
    .unwrap();
    let conns = site.map(|s| s.accepted.load(Ordering::SeqCst));
    // Replay at least 3 s after recording, so a frozen clock can be told
    // from a running one.
    let wait = t1 + 3000 - now_ms();
    if wait > 0 {
        tokio::time::sleep(Duration::from_millis(wait as u64)).await;
    }
    let t2 = now_ms();
    // At DPR 2 the page picks the 2x candidate (photo-800), which was never
    // recorded.
    let dom = load(&proxy, &leaves, 2, &url).await;
    let st = proxy.stats();
    eprintln!("replay stats: {st:?}");
    assert!(dom.contains("archived page"), "replay: {dom}");
    assert_eq!(
        attr(&dom, "data").as_deref(),
        Some("hello"),
        "replay: {dom}"
    );
    // The 400-pixel variant is served for photo-800, and an image from a 2x
    // candidate reports half its pixel width.
    assert_eq!(
        attr(&dom, "img").as_deref(),
        Some("200"),
        "replay, image variant: {dom}"
    );
    assert_ne!(
        attr(&dom, "ws").as_deref(),
        Some("open"),
        "WebSocket opened offline: {dom}"
    );
    // The clock shows the capture time, not now.
    let shown: i64 = attr(&dom, "now").unwrap().parse().unwrap();
    // The clock shows the capture time (plus the time since the page
    // loaded), not now.
    assert!(
        shown >= t0 && shown <= t1 + 1000 && t2 >= t1 + 3000,
        "clock not frozen: {shown} (recorded {t0}..{t1}, replayed at {t2})"
    );
    assert_eq!(st.image_variant, 1, "{st:?}");
    // The beacon was recorded too, so it is replayed (exact), not answered
    // empty; empty answers are covered in tests/replay.rs.
    assert!(st.exact >= 5, "page, css, js, json, beacon: {st:?}");
    // Only the page's own origin counts: Chrome also makes background
    // calls of its own (time sync, Google services), which offline are
    // answered "not archived" and never leave the proxy.
    let origin = url.trim_end_matches("/page.html").to_owned();
    let page_misses: Vec<String> = proxy
        .recent_misses()
        .into_iter()
        .filter(|u| u.starts_with(&origin))
        .collect();
    assert!(
        page_misses.is_empty(),
        "{st:?}, page requests missed: {page_misses:?}"
    );
    // Nothing reached the network.
    assert_eq!(st.upstream, 0, "{st:?}");
    if let (Some(s), Some(n)) = (site, conns) {
        assert_eq!(
            s.accepted.load(Ordering::SeqCst),
            n,
            "a connection reached the site"
        );
    }
}

/// `FEROVAULT_E2E_PHASE` = `record` or `replay` runs one half against
/// `FEROVAULT_E2E_DIR`, so CI can run the replay in a network namespace with
/// only loopback (ci/replay-e2e.sh). Unset: both halves in one process,
/// with the site still up and counting connections.
#[tokio::test(flavor = "multi_thread")]
async fn page_recorded_then_replayed_offline_at_another_pixel_ratio() {
    if std::env::var_os("FEROVAULT_E2E").is_none() {
        eprintln!("skipped: set FEROVAULT_E2E=1 to run the browser test");
        return;
    }
    let phase = std::env::var("FEROVAULT_E2E_PHASE").unwrap_or_default();
    let dir = std::env::var_os("FEROVAULT_E2E_DIR").map(PathBuf::from);
    match (phase.as_str(), dir) {
        ("record", Some(d)) => drop(record(&d).await),
        ("replay", Some(d)) => replay(&d, None).await,
        ("", _) => {
            let tmp = tempfile::tempdir().unwrap();
            let site = record(tmp.path()).await;
            replay(tmp.path(), Some(&site)).await;
        }
        (p, d) => panic!("FEROVAULT_E2E_PHASE={p:?} needs FEROVAULT_E2E_DIR (got {d:?})"),
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}
