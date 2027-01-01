// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1f: replay tiers, empty answers, Range, clock freezing, the five
//! modes, and that Offline and Time travel never reach the network.
//!
//! Each test records from a local test site in Live mode, then switches
//! mode. The site stays up and counts connections, so "nothing went out"
//! is measured, not assumed.

mod common;
use common::*;

fn doc() -> [(&'static str, &'static str); 1] {
    [("sec-fetch-dest", "document")]
}

/// A site whose answers are set per path by the test.
fn site_of(pages: Arc<Mutex<HashMap<String, Resp2>>>) -> Route {
    Arc::new(move |r: &Req| {
        let path = r.path.clone();
        match pages.lock().unwrap().get(&path) {
            Some(p) => p.to_resp(),
            None => Resp::Full {
                status: 404,
                headers: vec![("content-type", "text/plain".into())],
                body: b"not here".to_vec(),
            },
        }
    })
}

/// A cloneable page description.
#[derive(Clone)]
struct Resp2 {
    status: u16,
    content_type: &'static str,
    extra: Vec<(&'static str, String)>,
    body: Vec<u8>,
    hangup: bool,
}

impl Resp2 {
    fn new(content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            content_type,
            extra: Vec::new(),
            body: body.into(),
            hangup: false,
        }
    }

    fn to_resp(&self) -> Resp {
        if self.hangup {
            return Resp::Hangup;
        }
        let mut headers = vec![("content-type", self.content_type.to_owned())];
        headers.extend(self.extra.iter().cloned());
        Resp::Full {
            status: self.status,
            headers,
            body: self.body.clone(),
        }
    }
}

struct World {
    site: Site,
    pages: Arc<Mutex<HashMap<String, Resp2>>>,
    s: Setup,
}

async fn world(pages: &[(&str, Resp2)], edit: impl FnOnce(&mut ProxyConfig)) -> World {
    let public = ca("public");
    let map: HashMap<String, Resp2> = pages
        .iter()
        .map(|(p, r)| ((*p).to_owned(), r.clone()))
        .collect();
    let pages = Arc::new(Mutex::new(map));
    let site = site(public.clone(), site_of(pages.clone())).await;
    let s = setup(&public, edit).await;
    World { site, pages, s }
}

impl World {
    async fn get(&self, method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Got {
        get(
            self.s.proxy.addr(),
            "localhost",
            self.site.port,
            &self.s.interception,
            method,
            path,
            extra,
            body,
        )
        .await
        .unwrap()
    }

    async fn record(&self, paths: &[&str]) {
        for p in paths {
            let g = self.get("GET", p, &doc(), b"").await;
            assert_eq!(g.status, 200, "{p}");
        }
        self.s.proxy.flush(Duration::from_secs(5)).await;
    }

    /// Switch mode and return a check that nothing reached the network.
    fn go(&self, mode: Mode) -> impl Fn(&World) + use<> {
        self.s.proxy.set_mode(mode);
        let conns = self.site.accepted.load(Ordering::SeqCst);
        let up = self.s.proxy.stats().upstream;
        move |w: &World| {
            assert_eq!(
                w.site.accepted.load(Ordering::SeqCst),
                conns,
                "a connection reached the site"
            );
            assert_eq!(
                w.s.proxy.stats().upstream,
                up,
                "the proxy tried to reach a server"
            );
        }
    }
}

fn tier(g: &Got) -> &str {
    g.headers
        .get("x-ferovault-tier")
        .map(String::as_str)
        .unwrap_or("")
}

const PAGE: &str =
    "<!doctype html><html><head><title>P</title></head><body>archived page</body></html>";

#[tokio::test(flavor = "multi_thread")]
async fn offline_replays_and_never_connects() {
    let w = world(
        &[
            ("/page.html", Resp2::new("text/html", PAGE)),
            ("/style.css", Resp2::new("text/css", "p{}")),
        ],
        |_| {},
    )
    .await;
    w.record(&["/page.html", "/style.css"]).await;
    let cap = w.s.store.captures().unwrap();
    let quiet = w.go(Mode::Offline);
    let g = w.get("GET", "/page.html", &doc(), b"").await;
    assert_eq!(g.status, 200);
    assert_eq!(tier(&g), "exact");
    assert!(
        cap.iter()
            .any(|c| c.id.to_string() == g.headers["x-ferovault-capture"])
    );
    assert!(g.headers.contains_key("x-ferovault-captured-at"));
    let html = String::from_utf8(g.body).unwrap();
    assert!(html.contains("archived page"));
    assert!(
        html.contains("<head><script>(()=>{const T="),
        "clock script injected: {html}"
    );
    assert_eq!(
        g.headers.get("x-ferovault-clock").map(String::as_str),
        Some("frozen")
    );
    let g = w.get("GET", "/style.css", &[], b"").await;
    assert_eq!(
        (g.status, g.body.as_slice(), tier(&g)),
        (200, &b"p{}"[..], "exact")
    );
    quiet(&w);
}

/// Opening a page from the archive notes the view (cleanup removes the
/// least recently viewed last); a file of the page does not. A capture in
/// the trash is not replayed.
#[tokio::test(flavor = "multi_thread")]
async fn page_views_are_noted_and_the_trash_is_not_replayed() {
    let w = world(
        &[
            ("/page.html", Resp2::new("text/html", PAGE)),
            ("/style.css", Resp2::new("text/css", "p{}")),
        ],
        |_| {},
    )
    .await;
    w.record(&["/page.html", "/style.css"]).await;
    let caps = w.s.store.captures().unwrap();
    let id = |p: &str| caps.iter().find(|c| c.page_url.ends_with(p)).unwrap().id;
    let (page, style) = (id("/page.html"), id("/style.css"));
    let quiet = w.go(Mode::Offline);
    // Control: the stylesheet, asked as a file of a page.
    let g = w
        .get("GET", "/style.css", &[("sec-fetch-dest", "style")], b"")
        .await;
    assert_eq!(g.status, 200);
    assert_eq!(w.s.store.viewed_at(style).unwrap(), None);
    let t0 = now_ms();
    let g = w.get("GET", "/page.html", &doc(), b"").await;
    assert_eq!(g.status, 200);
    let seen = w.s.store.viewed_at(page).unwrap().expect("view noted");
    assert!(seen >= t0 && seen <= now_ms(), "{seen}");
    // In the trash: not archived, as far as replay knows.
    w.s.store.trash(page, now_ms()).unwrap();
    let g = w.get("GET", "/page.html", &doc(), b"").await;
    assert_ne!(g.status, 200, "a trashed capture is not replayed");
    assert_eq!(tier(&g), "miss");
    w.s.store.restore(page).unwrap();
    assert_eq!(w.get("GET", "/page.html", &doc(), b"").await.status, 200);
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn normalised_tier_ignores_trackers_order_and_form_order() {
    let w = world(
        &[
            ("/s?a=1&b=2", Resp2::new("text/plain", "search")),
            ("/api", Resp2::new("application/json", r#"{"ok":1}"#)),
        ],
        |_| {},
    )
    .await;
    w.record(&["/s?a=1&b=2"]).await;
    let form = [("content-type", "application/x-www-form-urlencoded")];
    // POST /api isn't in the page map by query; map it by path.
    assert_eq!(w.get("POST", "/api", &form, b"x=1&y=2").await.status, 200);
    w.s.proxy.flush(Duration::from_secs(5)).await;
    let quiet = w.go(Mode::Offline);
    let g = w.get("GET", "/s?utm_source=mail&b=2&a=1", &[], b"").await;
    assert_eq!(
        (g.body.as_slice(), tier(&g)),
        (&b"search"[..], "normalised")
    );
    let g = w
        .get("POST", "/api", &form, b"y=2&_=1700000000000&x=1")
        .await;
    assert_eq!(
        (g.body.as_slice(), tier(&g)),
        (&br#"{"ok":1}"#[..], "normalised")
    );
    // A different body is a different request: offline it gets the empty
    // answer, not the stored one.
    let g = w.get("POST", "/api", &form, b"x=9").await;
    assert_eq!((g.status, tier(&g)), (204, "empty"));
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn site_rules_ignore_session_params_and_json_keys() {
    let w = world(
        &[
            ("/p?sid=1", Resp2::new("text/plain", "p")),
            ("/q", Resp2::new("application/json", "{}")),
        ],
        |c| {
            c.rules = rule_set(
                r#"
[[rule]]
name = "local"
include = ["localhost:*"]
[rule.replay]
ignore_params = ["sid"]
ignore_json_keys = ["ts", "rid"]
"#,
            )
        },
    )
    .await;
    w.record(&["/p?sid=1"]).await;
    let json = [("content-type", "application/json")];
    w.get("POST", "/q", &json, br#"{"q":"rust","ts":1,"rid":"a"}"#)
        .await;
    w.s.proxy.flush(Duration::from_secs(5)).await;
    let quiet = w.go(Mode::Offline);
    let g = w.get("GET", "/p?sid=2", &[], b"").await;
    assert_eq!((g.body.as_slice(), tier(&g)), (&b"p"[..], "site"));
    let g = w
        .get("POST", "/q", &json, br#"{"rid":"b","q":"rust","ts":2}"#)
        .await;
    assert_eq!((g.body.as_slice(), tier(&g)), (&b"{}"[..], "site"));
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_image_size_is_served_from_a_recorded_variant() {
    let w = world(
        &[
            (
                "/img/photo-400.png?w=400",
                Resp2::new("image/png", vec![4u8; 40]),
            ),
            (
                "/img/photo-1200.png?w=1200",
                Resp2::new("image/png", vec![12u8; 120]),
            ),
        ],
        |_| {},
    )
    .await;
    let img = [("sec-fetch-dest", "image")];
    w.get("GET", "/img/photo-400.png?w=400", &img, b"").await;
    w.get("GET", "/img/photo-1200.png?w=1200", &img, b"").await;
    w.s.proxy.flush(Duration::from_secs(5)).await;
    let quiet = w.go(Mode::Offline);
    // 800 asked: the closest at or above is 1200.
    let g = w.get("GET", "/img/photo-800.png?w=800", &img, b"").await;
    assert_eq!(tier(&g), "image-variant");
    assert_eq!(g.body, vec![12u8; 120]);
    // 2000 asked: nothing at or above, so the largest below.
    let g = w.get("GET", "/img/photo-2000.png?w=2000", &img, b"").await;
    assert_eq!(g.body, vec![12u8; 120]);
    // Not an image request: no variant.
    let g = w
        .get(
            "GET",
            "/img/photo-800.png?w=800",
            &[("sec-fetch-dest", "script")],
            b"",
        )
        .await;
    assert_eq!((g.status, tier(&g)), (404, "miss"));
    assert_eq!(w.s.proxy.stats().image_variant, 2);
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn unmatched_requests_get_empty_answers_or_not_archived() {
    let w = world(&[("/a", Resp2::new("text/plain", "a"))], |_| {}).await;
    w.record(&["/a"]).await;
    let quiet = w.go(Mode::Offline);
    let g = w
        .get(
            "POST",
            "/collect",
            &[("content-type", "text/plain")],
            b"beacon",
        )
        .await;
    assert_eq!((g.status, tier(&g)), (204, "empty"));
    let pre = [
        ("origin", "https://localhost:1"),
        ("access-control-request-method", "PUT"),
        ("access-control-request-headers", "x-trace"),
    ];
    let g = w.get("OPTIONS", "/api", &pre, b"").await;
    assert_eq!(g.status, 204);
    assert_eq!(
        g.headers["access-control-allow-origin"],
        "https://localhost:1"
    );
    assert_eq!(g.headers["access-control-allow-methods"], "PUT");
    assert_eq!(g.headers["access-control-allow-headers"], "x-trace");
    let g = w.get("GET", "/never", &doc(), b"").await;
    assert_eq!((g.status, tier(&g)), (404, "miss"));
    assert!(String::from_utf8_lossy(&g.body).contains("Not archived"));
    let g = w
        .get("GET", "/never.js", &[("sec-fetch-dest", "script")], b"")
        .await;
    assert_eq!((g.status, g.body.len()), (404, 0));
    let m = w.s.proxy.recent_misses();
    assert_eq!(m.len(), 2, "{m:?}");
    assert!(
        m[0].ends_with("/never") && m[1].ends_with("/never.js"),
        "{m:?}"
    );
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn trackers_get_empty_answers_offline() {
    let w = world(&[], |c| c.trackers = Trackers::new(["localhost"])).await;
    let quiet = w.go(Mode::Offline);
    let g = w
        .get("GET", "/pixel.gif", &[("sec-fetch-dest", "image")], b"")
        .await;
    assert_eq!((g.status, tier(&g)), (204, "empty"));
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_refuses_tunnels_websockets_and_other_protocols() {
    let w = world(&[("/a", Resp2::new("text/plain", "a"))], |c| {
        c.never_intercept = vec![Pattern::parse("127.0.0.1:*").unwrap()];
    })
    .await;
    w.record(&["/a"]).await;
    let quiet = w.go(Mode::Offline);
    let p = w.s.proxy.addr();
    // A never-intercept host would be a tunnel; offline it is refused.
    let r = tunnel(p, "127.0.0.1", w.site.port, &w.s.interception).await;
    assert!(r.is_err(), "tunnel opened offline");
    // Something that is not TLS after CONNECT: refused too.
    let mut s = TcpStream::connect(p).await.unwrap();
    s.write_all(
        format!(
            "CONNECT 127.0.0.1:{0} HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\r\n",
            w.site.port
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    read_head(&mut s).await.unwrap();
    s.write_all(b"SSH-2.0-x\r\n").await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), s.read_to_end(&mut rest)).await;
    // A WebSocket upgrade on an intercepted host.
    let ws = [
        ("upgrade", "websocket"),
        ("connection", "upgrade"),
        ("sec-websocket-version", "13"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ];
    let g = w.get("GET", "/ws", &ws, b"").await;
    assert_eq!((g.status, tier(&g)), (403, "refused"));
    // Plain HTTP through the proxy, not CONNECT.
    let mut s = TcpStream::connect(p).await.unwrap();
    s.write_all(
        format!(
            "GET http://localhost:{}/a HTTP/1.1\r\nHost: localhost\r\nconnection: close\r\n\r\n",
            w.site.port
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let head = read_head(&mut s).await.unwrap();
    assert!(
        head.starts_with(b"HTTP/1.1 404"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    assert!(w.s.proxy.stats().refused >= 3, "{:?}", w.s.proxy.stats());
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn range_requests_are_answered_from_the_full_resource() {
    let media: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
    let w = world(
        &[(
            "/media.bin",
            Resp2::new("application/octet-stream", media.clone()),
        )],
        |_| {},
    )
    .await;
    w.record(&["/media.bin"]).await;
    let quiet = w.go(Mode::Offline);
    let g = w
        .get("GET", "/media.bin", &[("range", "bytes=100-199")], b"")
        .await;
    assert_eq!(g.status, 206);
    assert_eq!(g.headers["content-range"], "bytes 100-199/1000");
    assert_eq!(g.body, media[100..200]);
    let g = w
        .get("GET", "/media.bin", &[("range", "bytes=-10")], b"")
        .await;
    assert_eq!(g.body, media[990..]);
    let g = w
        .get("GET", "/media.bin", &[("range", "bytes=5000-")], b"")
        .await;
    assert_eq!(g.status, 416);
    assert_eq!(g.headers["content-range"], "bytes */1000");
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn clock_script_hash_is_added_to_the_csp() {
    let mut page = Resp2::new("text/html", PAGE);
    page.extra = vec![("content-security-policy", "default-src 'self'".into())];
    let w = world(&[("/csp.html", page)], |_| {}).await;
    w.record(&["/csp.html"]).await;
    let quiet = w.go(Mode::Offline);
    let g = w.get("GET", "/csp.html", &doc(), b"").await;
    let csp = &g.headers["content-security-policy"];
    assert!(
        csp.starts_with("default-src 'self'; script-src 'self' 'sha256-"),
        "{csp}"
    );
    // The hash is the hash of the injected script.
    let html = String::from_utf8(g.body).unwrap();
    let script = html
        .split("<script>")
        .nth(1)
        .unwrap()
        .split("</script>")
        .next()
        .unwrap();
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, script.as_bytes());
    let want = format!("'sha256-{}'", b64(d.as_ref()));
    assert!(csp.contains(&want), "{csp} lacks {want}");
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn clock_freezing_can_be_switched_off() {
    let w = world(&[("/p.html", Resp2::new("text/html", PAGE))], |c| {
        c.freeze_clock = false
    })
    .await;
    w.record(&["/p.html"]).await;
    w.s.proxy.set_mode(Mode::Offline);
    let g = w.get("GET", "/p.html", &doc(), b"").await;
    assert_eq!(g.body, PAGE.as_bytes());
    assert!(!g.headers.contains_key("x-ferovault-clock"));
}

#[tokio::test(flavor = "multi_thread")]
async fn time_travel_serves_the_capture_as_of_a_date() {
    let w = world(&[("/news", Resp2::new("text/plain", "old"))], |_| {}).await;
    w.record(&["/news"]).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let between = now_ms();
    tokio::time::sleep(Duration::from_millis(30)).await;
    w.pages
        .lock()
        .unwrap()
        .insert("/news".into(), Resp2::new("text/plain", "new"));
    w.record(&["/news"]).await;
    let quiet = w.go(Mode::Offline);
    assert_eq!(w.get("GET", "/news", &[], b"").await.body, b"new");
    w.s.proxy.set_mode(Mode::TimeTravel(between));
    assert_eq!(w.get("GET", "/news", &[], b"").await.body, b"old");
    w.s.proxy.set_mode(Mode::TimeTravel(between + 3_600_000));
    assert_eq!(w.get("GET", "/news", &[], b"").await.body, b"new");
    // Before the first capture: the nearest one.
    w.s.proxy.set_mode(Mode::TimeTravel(0));
    assert_eq!(w.get("GET", "/news", &[], b"").await.body, b"old");
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_first_uses_the_archive_and_fetches_the_rest_live() {
    let w = world(
        &[
            ("/old", Resp2::new("text/plain", "archived")),
            ("/fresh", Resp2::new("text/plain", "live")),
        ],
        |_| {},
    )
    .await;
    w.record(&["/old"]).await;
    w.pages
        .lock()
        .unwrap()
        .insert("/old".into(), Resp2::new("text/plain", "changed"));
    w.s.proxy.set_mode(Mode::ArchiveFirst);
    let before = w.site.seen.lock().unwrap().len();
    let g = w.get("GET", "/old", &[], b"").await;
    assert_eq!((g.body.as_slice(), tier(&g)), (&b"archived"[..], "exact"));
    assert_eq!(
        w.site.seen.lock().unwrap().len(),
        before,
        "archived page fetched live"
    );
    let g = w.get("GET", "/fresh", &doc(), b"").await;
    assert_eq!(g.body, b"live");
    assert!(!g.headers.contains_key("x-ferovault-tier"));
    // And what was fetched live is recorded.
    w.s.proxy.flush(Duration::from_secs(5)).await;
    w.s.proxy.set_mode(Mode::Offline);
    assert_eq!(w.get("GET", "/fresh", &[], b"").await.body, b"live");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_archived_body_never_replays_as_complete() {
    let mut x = 0x1234_5678u32;
    let body: Vec<u8> = (0..2 << 20)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    let w = world(&[("/v.bin", Resp2::new("video/mp4", body.clone()))], |_| {}).await;
    w.record(&["/v.bin"]).await;
    let quiet = w.go(Mode::Offline);
    // Intact: replays in full, streamed from the store.
    let g = w.get("GET", "/v.bin", &[], b"").await;
    assert!(g.body == body, "intact body differs");
    let hex = ferovault_store::Hash::of(&body).to_hex();
    let path = w.s.store.root().join("blobs").join(&hex[..2]).join(&hex);
    let good = std::fs::read(&path).unwrap();
    for at in [good.len() / 2, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 0x55;
        std::fs::write(&path, &bad).unwrap();
        let r = get(
            w.s.proxy.addr(),
            "localhost",
            w.site.port,
            &w.s.interception,
            "GET",
            "/v.bin",
            &[],
            b"",
        )
        .await;
        assert!(
            r.is_err(),
            "a damaged body (byte {at}) replayed as complete"
        );
    }
    std::fs::write(&path, &good).unwrap();
    quiet(&w);
}

#[tokio::test(flavor = "multi_thread")]
async fn large_request_bodies_go_live_in_archive_first() {
    let w = world(&[("/upload", Resp2::new("text/plain", "stored"))], |c| {
        c.max_request_body = 16
    })
    .await;
    w.s.proxy.set_mode(Mode::ArchiveFirst);
    let before = w.site.seen.lock().unwrap().len();
    let big = vec![b'x'; 1000];
    let g = w
        .get(
            "POST",
            "/upload",
            &[("content-type", "application/octet-stream")],
            &big,
        )
        .await;
    assert_eq!((g.status, g.body.as_slice()), (200, &b"stored"[..]));
    let seen = w.site.seen.lock().unwrap();
    assert_eq!(seen.len(), before + 1, "the upload did not reach the site");
    assert_eq!(seen.last().unwrap().body.len(), 1000);
}

#[tokio::test(flavor = "multi_thread")]
async fn live_with_fallback_uses_the_archive_when_the_site_fails() {
    let w = world(&[("/doc", Resp2::new("text/plain", "v1"))], |_| {}).await;
    w.record(&["/doc"]).await;
    w.s.proxy.set_mode(Mode::LiveWithFallback);
    w.pages
        .lock()
        .unwrap()
        .insert("/doc".into(), Resp2::new("text/plain", "v2"));
    let g = w.get("GET", "/doc", &[], b"").await;
    assert_eq!(g.body, b"v2", "the site works: live");
    let mut gone = Resp2::new("text/plain", "gone");
    gone.status = 410;
    w.pages.lock().unwrap().insert("/doc".into(), gone);
    let g = w.get("GET", "/doc", &[], b"").await;
    assert_eq!((g.status, tier(&g)), (200, "exact"));
    assert!(g.body == b"v1" || g.body == b"v2", "an archived copy");
    let mut down = Resp2::new("text/plain", "");
    down.hangup = true;
    w.pages.lock().unwrap().insert("/doc".into(), down);
    let g = w.get("GET", "/doc", &[], b"").await;
    assert_eq!(
        (g.status, tier(&g)),
        (200, "exact"),
        "unreachable site: archived copy"
    );
    // Not archived and failing: the normal error.
    let g = w.get("GET", "/other", &[], b"").await;
    assert_eq!(g.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_proxy_replays_what_is_in_the_store() {
    let public = ca("public");
    let pages = Arc::new(Mutex::new(HashMap::from([(
        "/p".to_owned(),
        Resp2::new("text/plain", "kept"),
    )])));
    let site = site(public.clone(), site_of(pages)).await;
    let dir = tempfile::tempdir().unwrap();
    let interception = ca("interception");
    let leaves = Arc::new(LeafCache::new(interception.clone(), LeafOptions::default()).unwrap());
    let cfg = ProxyConfig {
        rules: archive(&["localhost:*"]),
        upstream: Upstream::Roots(vec![public.cert().der().clone()]),
        trackers: Trackers::none(),
        ..Default::default()
    };
    {
        let store = Store::open(dir.path()).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = RunningProxy::start(cfg.clone(), leaves.clone(), store, l)
            .await
            .unwrap();
        get(
            p.addr(),
            "localhost",
            site.port,
            &interception,
            "GET",
            "/p",
            &[],
            b"",
        )
        .await
        .unwrap();
        p.shutdown().await;
    }
    let store = Store::open(dir.path()).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = RunningProxy::start(
        ProxyConfig {
            mode: Mode::Offline,
            ..cfg
        },
        leaves,
        store,
        l,
    )
    .await
    .unwrap();
    assert_eq!(p.archived_exchanges(), 1);
    let conns = site.accepted.load(Ordering::SeqCst);
    let g = get(
        p.addr(),
        "localhost",
        site.port,
        &interception,
        "GET",
        "/p",
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.body, b"kept");
    assert_eq!(site.accepted.load(Ordering::SeqCst), conns);
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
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
