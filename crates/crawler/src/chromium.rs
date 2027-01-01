// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The Chromium engine: headless Chromium driven over the DevTools
//! protocol, through the proxy.
//!
//! The browser runs restricted:
//!
//! - A fresh profile in a temporary folder, removed afterwards, so every
//!   crawl is a first visit.
//! - All traffic goes to the proxy, loopback included. Its own name
//!   lookups are mapped to "not found", and WebRTC may not send UDP around
//!   the proxy, so the proxy is its only way out.
//! - Background services (updates, sync, translation, metrics, safe
//!   browsing lists) are off.
//! - It trusts the proxy's leaves by their key (`spki_pins`) and checks
//!   every other certificate as usual.
//! - Chromium's own sandbox stays on unless [`ChromiumConfig::sandbox`] is
//!   false (needed where unprivileged user namespaces are blocked, for
//!   example some CI runners).
//!
//! A page is loaded at a device pixel ratio of 2, so the larger image
//! variants are stored too. After the load the engine waits for the
//! network to be idle, scrolls to the end in steps (waiting again after
//! each), and reads the links from the rendered page. Every request carries
//! the proxy's crawler token.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

/// How to run Chromium.
#[derive(Clone, Debug)]
pub struct ChromiumConfig {
    /// The Chromium or Chrome binary.
    pub path: PathBuf,
    /// Keep Chromium's own sandbox on.
    pub sandbox: bool,
    /// Base64 SHA-256 hashes of the proxy's leaf keys ([`spki_pin`]).
    pub spki_pins: Vec<String>,
    /// Window size in CSS pixels.
    pub width: u32,
    /// Window height in CSS pixels.
    pub height: u32,
    /// Device pixel ratio.
    pub scale: f64,
    /// Longest time for one page, scrolling included.
    pub page_timeout: Duration,
    /// The network counts as idle after this long without a request in
    /// flight.
    pub idle: Duration,
    /// Most scroll steps per page.
    pub max_scrolls: u32,
}

impl ChromiumConfig {
    /// Settings with the defaults from DESIGN.md (1280 x 800 at ratio 2).
    pub fn new(path: PathBuf, spki_pins: Vec<String>) -> Self {
        Self {
            path,
            sandbox: true,
            spki_pins,
            width: 1280,
            height: 800,
            scale: 2.0,
            page_timeout: Duration::from_secs(45),
            idle: Duration::from_millis(500),
            max_scrolls: 20,
        }
    }

    /// Look for Chromium: `$CHROME`, then the usual names on `PATH`, then
    /// the usual install places.
    pub fn find() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("CHROME").map(PathBuf::from)
            && p.is_file()
        {
            return Some(p);
        }
        let names = [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
            "chrome",
            "chrome-headless-shell",
        ];
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                for n in names {
                    for cand in [dir.join(n), dir.join(format!("{n}.exe"))] {
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                }
            }
        }
        let fixed = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ];
        fixed.iter().map(PathBuf::from).find(|p| p.is_file())
    }
}

/// The `--ignore-certificate-errors-spki-list` entry for a certificate:
/// base64 of the SHA-256 of its subject public key info.
pub fn spki_pin(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    let d = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        cert.tbs_certificate.subject_pki.raw,
    );
    Some(base64(d.as_ref()))
}

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A Chromium failure.
#[derive(Debug, thiserror::Error)]
pub enum ChromiumError {
    /// Starting the browser.
    #[error("starting Chromium: {0}")]
    Start(String),
    /// The DevTools connection.
    #[error("DevTools: {0}")]
    Protocol(String),
    /// The page did not load.
    #[error("page load: {0}")]
    Load(String),
    /// The page took longer than the timeout.
    #[error("page timed out")]
    Timeout,
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>;
type Sessions = Arc<Mutex<HashMap<String, mpsc::UnboundedSender<(String, Value)>>>>;

/// A running browser, killed when dropped.
pub struct Browser {
    child: Option<tokio::process::Child>,
    profile: Option<tempfile::TempDir>,
    out: mpsc::UnboundedSender<Message>,
    pending: Pending,
    sessions: Sessions,
    next: AtomicU64,
    cfg: ChromiumConfig,
    token: String,
}

impl std::fmt::Debug for Browser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Browser")
            .field("path", &self.cfg.path)
            .finish()
    }
}

impl Drop for Browser {
    /// Without [`Browser::close`]: kill the process, and remove the profile
    /// once it has exited (Chromium writes to it until then).
    fn drop(&mut self) {
        let (Some(mut child), profile) = (self.child.take(), self.profile.take()) else {
            return;
        };
        let _ = child.start_kill();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = child.wait().await;
                drop(profile);
            });
        }
    }
}

/// What a page load gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Loaded {
    /// Status of the main document, if a response came.
    pub status: Option<u16>,
    /// `Retry-After` of the main document.
    pub retry_after: Option<String>,
    /// Links in the rendered page (absolute, http and https, no fragment),
    /// unless it says nofollow.
    pub links: Vec<String>,
    /// Requests the page made, the document included.
    pub requests: usize,
    /// The consent selector was found and clicked.
    pub consent_clicked: bool,
    /// The rendered page (`document.documentElement.outerHTML`), for
    /// comparison; at most 8 MiB.
    pub html: Option<String>,
    /// A PNG of the whole page, [`SHOT_WIDTH`] pixels wide (one pixel per
    /// CSS pixel) and at most [`SHOT_MAX_HEIGHT`] high, when asked for.
    pub screenshot: Option<Vec<u8>>,
}

/// Width of screenshots, in pixels: the window width.
pub const SHOT_WIDTH: u32 = 1280;
/// Screenshots stop at this height, in pixels.
pub const SHOT_MAX_HEIGHT: u32 = 8000;

/// Decode standard base64 (the DevTools screenshot data).
fn unbase64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        match chunk.len() {
            4 => out.extend_from_slice(&bytes[1..4]),
            3 => out.extend_from_slice(&bytes[1..3]),
            2 => out.push(bytes[1]),
            _ => return None,
        }
    }
    Some(out)
}

/// What a page load should do.
#[derive(Clone, Copy, Debug, Default)]
pub struct LoadOptions<'a> {
    /// Sent as `Referer`.
    pub referer: Option<&'a str>,
    /// A `name=value` cookie set for the page before it loads.
    pub cookie: Option<&'a str>,
    /// A selector to click after the load; the page is then loaded again.
    pub click: Option<&'a str>,
    /// Take a screenshot of the page once it is loaded and scrolled.
    pub screenshot: bool,
}

fn args(cfg: &ChromiumConfig, proxy: std::net::SocketAddr, profile: &Path) -> Vec<String> {
    let mut a =
        vec![
        "--headless".to_owned(),
        "--remote-debugging-port=0".to_owned(),
        format!("--user-data-dir={}", profile.display()),
        format!("--proxy-server=http://{proxy}"),
        // Loopback goes through the proxy too.
        "--proxy-bypass-list=<-loopback>".to_owned(),
        // No name lookups of its own: the proxy is the only way out.
        format!("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {}", proxy.ip()),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned(),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--disable-background-networking".to_owned(),
        "--disable-component-update".to_owned(),
        "--disable-sync".to_owned(),
        "--disable-extensions".to_owned(),
        "--disable-default-apps".to_owned(),
        "--disable-domain-reliability".to_owned(),
        "--disable-client-side-phishing-detection".to_owned(),
        "--metrics-recording-only".to_owned(),
        "--safebrowsing-disable-auto-update".to_owned(),
        "--disable-features=Translate,MediaRouter,OptimizationHints,AutofillServerCommunication"
            .to_owned(),
        "--password-store=basic".to_owned(),
        "--use-mock-keychain".to_owned(),
        "--mute-audio".to_owned(),
        "--hide-scrollbars".to_owned(),
        "--disable-gpu".to_owned(),
        format!("--window-size={},{}", cfg.width, cfg.height),
        // Set per tab as well; this makes it hold from the first paint.
        format!("--force-device-scale-factor={}", cfg.scale),
    ];
    if !cfg.spki_pins.is_empty() {
        a.push(format!(
            "--ignore-certificate-errors-spki-list={}",
            cfg.spki_pins.join(",")
        ));
    }
    if !cfg.sandbox {
        a.push("--no-sandbox".to_owned());
    }
    a.push("about:blank".to_owned());
    a
}

impl Browser {
    /// Start Chromium with all traffic through `proxy`. `token` is the
    /// proxy's crawler token.
    pub async fn start(
        cfg: &ChromiumConfig,
        proxy: std::net::SocketAddr,
        token: &str,
    ) -> Result<Self, ChromiumError> {
        let profile = tempfile::Builder::new()
            .prefix("ferovault-chromium-")
            .tempdir()
            .map_err(|e| ChromiumError::Start(e.to_string()))?;
        let child = tokio::process::Command::new(&cfg.path)
            .args(args(cfg, proxy, profile.path()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| ChromiumError::Start(format!("{}: {e}", cfg.path.display())))?;
        let mut child = child;
        // Keep the last lines Chromium prints, to explain a failed start.
        let log: Arc<std::sync::Mutex<std::collections::VecDeque<String>>> = Default::default();
        if let Some(err) = child.stderr.take() {
            let log = log.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let mut lines = tokio::io::BufReader::new(err).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    let mut g = log.lock().unwrap_or_else(|e| e.into_inner());
                    if g.len() == 20 {
                        g.pop_front();
                    }
                    g.push_back(l);
                }
            });
        }
        let tail = |log: &std::sync::Mutex<std::collections::VecDeque<String>>| {
            let g = log.lock().unwrap_or_else(|e| e.into_inner());
            g.iter().cloned().collect::<Vec<_>>().join("\n")
        };
        // Chromium writes its DevTools port and path to this file.
        let port_file = profile.path().join("DevToolsActivePort");
        let deadline = Instant::now() + Duration::from_secs(30);
        let ws = loop {
            if let Ok(s) = std::fs::read_to_string(&port_file) {
                let mut l = s.lines();
                if let (Some(port), Some(path)) = (l.next(), l.next()) {
                    break format!("ws://127.0.0.1:{}{}", port.trim(), path.trim());
                }
            }
            if let Ok(Some(st)) = child.try_wait() {
                return Err(ChromiumError::Start(format!(
                    "exited with {st}:\n{}",
                    tail(&log)
                )));
            }
            if Instant::now() > deadline {
                return Err(ChromiumError::Start(format!(
                    "no DevToolsActivePort after 30 s:\n{}",
                    tail(&log)
                )));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let (stream, _) = tokio_tungstenite::connect_async(&ws)
            .await
            .map_err(|e| ChromiumError::Start(format!("DevTools at {ws}: {e}")))?;
        let (mut sink, mut source) = stream.split();
        let (out, mut out_rx) = mpsc::unbounded_channel::<Message>();
        tokio::spawn(async move {
            while let Some(m) = out_rx.recv().await {
                if sink.send(m).await.is_err() {
                    break;
                }
            }
        });
        let pending: Pending = Default::default();
        let sessions: Sessions = Default::default();
        let (p, s) = (pending.clone(), sessions.clone());
        tokio::spawn(async move {
            while let Some(Ok(m)) = source.next().await {
                let Message::Text(t) = m else {
                    continue;
                };
                let Ok(v) = serde_json::from_str::<Value>(t.as_str()) else {
                    continue;
                };
                if let Some(id) = v.get("id").and_then(Value::as_u64) {
                    if let Some(tx) = p.lock().await.remove(&id) {
                        let r = match v.get("error") {
                            Some(e) => Err(e.to_string()),
                            None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
                        };
                        let _ = tx.send(r);
                    }
                } else if let (Some(method), Some(sid)) = (
                    v.get("method").and_then(Value::as_str),
                    v.get("sessionId").and_then(Value::as_str),
                ) && let Some(tx) = s.lock().await.get(sid)
                {
                    let _ = tx.send((method.to_owned(), v["params"].clone()));
                }
            }
            // The connection ended: fail everything still waiting.
            for (_, tx) in p.lock().await.drain() {
                let _ = tx.send(Err("DevTools connection closed".into()));
            }
        });
        Ok(Self {
            child: Some(child),
            profile: Some(profile),
            out,
            pending,
            sessions,
            next: AtomicU64::new(1),
            cfg: cfg.clone(),
            token: token.to_owned(),
        })
    }

    /// Close the browser: ask it to quit, wait for it (killing it after
    /// five seconds), then remove its profile.
    pub async fn close(mut self) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.call(None, "Browser.close", json!({})),
        )
        .await;
        if let Some(mut c) = self.child.take()
            && tokio::time::timeout(Duration::from_secs(5), c.wait())
                .await
                .is_err()
        {
            let _ = c.kill().await;
        }
        // Dropping the profile now removes it: nothing writes to it any more.
        self.profile.take();
    }

    async fn call(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, ChromiumError> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        self.out
            .send(Message::Text(msg.to_string().into()))
            .map_err(|_| ChromiumError::Protocol("DevTools connection closed".into()))?;
        match tokio::time::timeout(Duration::from_secs(30), rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(e))) => Err(ChromiumError::Protocol(format!("{method}: {e}"))),
            Ok(Err(_)) => Err(ChromiumError::Protocol("DevTools connection closed".into())),
            Err(_) => Err(ChromiumError::Protocol(format!("{method}: no answer"))),
        }
    }

    /// Load `url` in a new tab, wait for it, scroll, and read its links.
    pub async fn load(&self, url: &str, o: LoadOptions<'_>) -> Result<Loaded, ChromiumError> {
        let target = self
            .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await?["targetId"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let r = self.load_in(&target, url, o).await;
        let _ = self
            .call(None, "Target.closeTarget", json!({ "targetId": target }))
            .await;
        r
    }

    async fn load_in(
        &self,
        target: &str,
        url: &str,
        o: LoadOptions<'_>,
    ) -> Result<Loaded, ChromiumError> {
        let (tx, mut events) = mpsc::unbounded_channel();
        let session = self
            .call(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target, "flatten": true }),
            )
            .await?["sessionId"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        self.sessions.lock().await.insert(session.clone(), tx);
        let r = self.drive(&session, &mut events, url, o).await;
        self.sessions.lock().await.remove(&session);
        r
    }

    async fn drive(
        &self,
        s: &str,
        events: &mut mpsc::UnboundedReceiver<(String, Value)>,
        url: &str,
        o: LoadOptions<'_>,
    ) -> Result<Loaded, ChromiumError> {
        let deadline = Instant::now() + self.cfg.page_timeout;
        let s = Some(s);
        self.call(s, "Network.enable", json!({})).await?;
        self.call(s, "Page.enable", json!({})).await?;
        self.call(s, "Network.setExtraHTTPHeaders", {
            let mut h = serde_json::Map::new();
            h.insert(
                ferovault_proxy::CRAWLER_HEADER.to_owned(),
                json!(self.token),
            );
            json!({ "headers": h })
        })
        .await?;
        self.call(
            s,
            "Network.setCacheDisabled",
            json!({ "cacheDisabled": true }),
        )
        .await?;
        self.call(
            s,
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": self.cfg.width,
                "height": self.cfg.height,
                "deviceScaleFactor": self.cfg.scale,
                "mobile": false,
            }),
        )
        .await?;
        if let Some((name, value)) = o.cookie.and_then(|c| c.split_once('=')) {
            self.call(
                s,
                "Network.setCookie",
                json!({ "name": name.trim(), "value": value.trim(), "url": url }),
            )
            .await?;
        }
        let mut net = Net {
            loaded_at_least: 1,
            ..Net::default()
        };
        let mut params = json!({ "url": url });
        if let Some(r) = o.referer {
            params["referrer"] = json!(r);
        }
        let nav = self.call(s, "Page.navigate", params).await?;
        if let Some(e) = nav.get("errorText").and_then(Value::as_str) {
            return Err(ChromiumError::Load(e.to_owned()));
        }
        net.document = nav["loaderId"].as_str().map(str::to_owned);
        self.settle(events, &mut net, true, deadline).await?;
        let mut clicked = false;
        if let Some(sel) = o.click {
            let js = format!(
                "(() => {{ const e = document.querySelector({}); if (!e) return false; e.click(); return true; }})()",
                serde_json::to_string(sel).unwrap_or_default()
            );
            clicked = self.eval(s, &js).await?.as_bool().unwrap_or(false);
            if clicked {
                self.settle(events, &mut net, false, deadline).await?;
                let before = net.loads;
                self.call(s, "Page.reload", json!({ "ignoreCache": true }))
                    .await?;
                net.document = None;
                net.loaded_at_least = before + 1;
                self.settle(events, &mut net, true, deadline).await?;
            }
        }
        // Scroll to the end in steps, so lazy content loads.
        for _ in 0..self.cfg.max_scrolls {
            let moved = self
                .eval(
                    s,
                    "(() => { const y = window.scrollY; window.scrollBy(0, window.innerHeight); return window.scrollY > y; })()",
                )
                .await?
                .as_bool()
                .unwrap_or(false);
            if !moved {
                break;
            }
            self.settle(events, &mut net, false, deadline).await?;
        }
        let links = self
            .eval(
                s,
                r#"(() => {
                    const m = [...document.querySelectorAll('meta[name][content]')].some(e =>
                        /^(robots|ferovault)$/i.test(e.name) && /(^|,)\s*(nofollow|none)\s*(,|$)/i.test(e.content));
                    if (m) return [];
                    return [...document.querySelectorAll('a[href], area[href]')]
                        .filter(a => !/(^|\s)nofollow(\s|$)/i.test(a.rel || ''))
                        .map(a => a.href);
                })()"#,
            )
            .await?;
        let mut seen = HashSet::new();
        let links = links
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|h| url::Url::parse(h).ok())
                    .filter(|u| matches!(u.scheme(), "http" | "https"))
                    .map(|mut u| {
                        u.set_fragment(None);
                        String::from(u)
                    })
                    .filter(|u| seen.insert(u.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let html = self
            .eval(
                s,
                "(() => { const h = document.documentElement.outerHTML; return h.length > 8388608 ? h.slice(0, 8388608) : h; })()",
            )
            .await?
            .as_str()
            .map(str::to_owned);
        let screenshot = if o.screenshot {
            Some(self.screenshot(s).await?)
        } else {
            None
        };
        Ok(Loaded {
            html,
            screenshot,
            status: net.status,
            retry_after: net.retry_after,
            links,
            requests: net.seen.len(),
            consent_clicked: clicked,
        })
    }

    /// The whole page from the top, at one pixel per CSS pixel, without
    /// animations, transitions and the text cursor, so that two loads of
    /// the same page give the same picture.
    async fn screenshot(&self, s: Option<&str>) -> Result<Vec<u8>, ChromiumError> {
        let h = self
            .eval(
                s,
                &format!(
                    r#"(async () => {{
                        const st = document.createElement('style');
                        st.textContent = '*, *::before, *::after {{ animation: none !important; transition: none !important; caret-color: transparent !important; }}';
                        (document.head || document.documentElement).appendChild(st);
                        window.scrollTo(0, 0);
                        await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
                        const d = document.documentElement, b = document.body;
                        const h = Math.max(d.scrollHeight, b ? b.scrollHeight : 0, window.innerHeight);
                        return Math.min(h, {SHOT_MAX_HEIGHT});
                    }})()"#
                ),
            )
            .await?
            .as_f64()
            .unwrap_or(f64::from(self.cfg.height));
        let r = self
            .call(
                s,
                "Page.captureScreenshot",
                json!({
                    "format": "png",
                    "captureBeyondViewport": true,
                    "fromSurface": true,
                    "clip": {
                        "x": 0, "y": 0,
                        "width": SHOT_WIDTH.min(self.cfg.width),
                        "height": h,
                        "scale": 1.0 / self.cfg.scale,
                    },
                }),
            )
            .await?;
        r["data"]
            .as_str()
            .and_then(unbase64)
            .ok_or_else(|| ChromiumError::Protocol("screenshot: no data".to_owned()))
    }

    async fn eval(&self, s: Option<&str>, js: &str) -> Result<Value, ChromiumError> {
        let r = self
            .call(
                s,
                "Runtime.evaluate",
                json!({ "expression": js, "returnByValue": true, "awaitPromise": true }),
            )
            .await?;
        if let Some(e) = r.get("exceptionDetails") {
            return Err(ChromiumError::Protocol(format!("script: {e}")));
        }
        Ok(r["result"]["value"].clone())
    }

    /// Wait until no request has been in flight for `idle` (and, with
    /// `need_load`, the load event has fired).
    async fn settle(
        &self,
        events: &mut mpsc::UnboundedReceiver<(String, Value)>,
        net: &mut Net,
        need_load: bool,
        deadline: Instant,
    ) -> Result<(), ChromiumError> {
        let mut quiet_since = Instant::now();
        loop {
            let ready = net.inflight.is_empty() && (!need_load || net.loads >= net.loaded_at_least);
            let now = Instant::now();
            if ready && now.duration_since(quiet_since) >= self.cfg.idle {
                return Ok(());
            }
            if now >= deadline {
                return Err(ChromiumError::Timeout);
            }
            let wake = if ready {
                quiet_since + self.cfg.idle
            } else {
                now + Duration::from_millis(100)
            }
            .min(deadline);
            tokio::select! {
                ev = events.recv() => {
                    let Some((method, p)) = ev else {
                        return Err(ChromiumError::Protocol("tab closed".into()));
                    };
                    if net.update(&method, &p) {
                        quiet_since = Instant::now();
                    }
                }
                _ = tokio::time::sleep_until(wake.into()) => {}
            }
        }
    }
}

/// Network state of a tab.
#[derive(Default)]
struct Net {
    inflight: HashSet<String>,
    seen: HashSet<String>,
    document: Option<String>,
    status: Option<u16>,
    retry_after: Option<String>,
    loads: u32,
    loaded_at_least: u32,
}

impl Net {
    /// Apply an event; true if the set of requests in flight changed.
    fn update(&mut self, method: &str, p: &Value) -> bool {
        let id = p["requestId"].as_str().unwrap_or("").to_owned();
        match method {
            "Network.requestWillBeSent" => {
                // Long-lived streams would keep the page busy forever.
                if p["type"].as_str() == Some("EventSource") {
                    return false;
                }
                if p["type"].as_str() == Some("Document") && self.document.is_none() {
                    self.document = p["loaderId"].as_str().map(str::to_owned);
                }
                self.seen.insert(id.clone());
                self.inflight.insert(id)
            }
            "Network.responseReceived" => {
                if Some(id.as_str()) == self.document.as_deref() {
                    let r = &p["response"];
                    self.status = r["status"].as_u64().map(|s| s as u16);
                    self.retry_after = r["headers"]
                        .as_object()
                        .and_then(|h| {
                            h.iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                                .and_then(|(_, v)| v.as_str())
                        })
                        .map(str::to_owned);
                }
                false
            }
            "Network.loadingFinished" | "Network.loadingFailed" => self.inflight.remove(&id),
            "Page.loadEventFired" => {
                self.loads += 1;
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbase64_decodes() {
        assert_eq!(unbase64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(unbase64("aGVsbG8h").unwrap(), b"hello!");
        assert_eq!(unbase64("aGk=").unwrap(), b"hi");
        assert!(unbase64("a$==").is_none());
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn restricted_arguments() {
        let cfg = ChromiumConfig::new(PathBuf::from("chrome"), vec!["pin".into()]);
        let a = args(&cfg, "127.0.0.1:9".parse().unwrap(), Path::new("/p"));
        for want in [
            "--proxy-server=http://127.0.0.1:9",
            "--proxy-bypass-list=<-loopback>",
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
            "--ignore-certificate-errors-spki-list=pin",
            "--user-data-dir=/p",
        ] {
            assert!(a.iter().any(|x| x == want), "{want}");
        }
        assert!(!a.iter().any(|x| x == "--no-sandbox"));
        let a = args(
            &ChromiumConfig {
                sandbox: false,
                ..cfg
            },
            "127.0.0.1:9".parse().unwrap(),
            Path::new("/p"),
        );
        assert!(a.iter().any(|x| x == "--no-sandbox"));
    }

    #[test]
    fn network_idle_tracking() {
        let mut n = Net {
            document: Some("L".into()),
            ..Net::default()
        };
        let p = |id: &str, ty: &str| json!({ "requestId": id, "type": ty, "loaderId": "L" });
        assert!(n.update("Network.requestWillBeSent", &p("L", "Document")));
        assert!(!n.update("Network.requestWillBeSent", &p("E", "EventSource")));
        n.update(
            "Network.responseReceived",
            &json!({ "requestId": "L", "response": { "status": 503, "headers": { "Retry-After": "3" } } }),
        );
        assert_eq!((n.status, n.retry_after.as_deref()), (Some(503), Some("3")));
        assert!(n.update("Network.loadingFinished", &p("L", "")));
        assert!(n.inflight.is_empty());
        assert_eq!(n.seen.len(), 1);
    }
}
