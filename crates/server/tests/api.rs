// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The server program with a config in a temporary folder: the admin API's
//! checks, proxy stop and start while the API stays up, the mode, paged
//! capture lists, the trash, and a clean stop.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ferovault_store::{Exchange, Manifest, Store};

const EXE: &str = env!("CARGO_BIN_EXE_ferovault-server");

/// A free port outside the ephemeral ranges (Linux 32768-60999, macOS and
/// Windows 49152-65535), each handed out once per run. The config needs
/// the number in advance, and a port-0 port that was free a moment ago
/// can be handed to another test's port-0 socket in between.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = (std::process::id() % 500) as u16 * 20;
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = 20_000 + (start + n) % 10_000;
        // Free to bind, and nobody answers on it (a listener on another
        // address of the same port would still take our connections).
        if TcpListener::bind(("127.0.0.1", p)).is_ok()
            && std::net::TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], p)),
                Duration::from_millis(200),
            )
            .is_err()
        {
            return p;
        }
    }
}

struct World {
    _dir: tempfile::TempDir,
    config: PathBuf,
    data: PathBuf,
    api: SocketAddr,
    proxy: SocketAddr,
}

fn world(extra: &str) -> World {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let (api, proxy) = (free_port(), free_port());
    let config = dir.path().join("ferovault.toml");
    let q = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
    std::fs::write(
        &config,
        format!(
            "data_dir = \"{}\"\nca_secret = \"{}\"\n{extra}\n[proxy]\nlisten = \"127.0.0.1:{proxy}\"\n\
             [api]\nlisten = \"127.0.0.1:{api}\"\n",
            q(&data),
            q(&dir.path().join("secret").join("ca.secret")),
        ),
    )
    .unwrap();
    World {
        config,
        data,
        api: format!("127.0.0.1:{api}").parse().unwrap(),
        proxy: format!("127.0.0.1:{proxy}").parse().unwrap(),
        _dir: dir,
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(w: &World) -> Running {
    let child = Command::new(EXE)
        .args(["run", "--config"])
        .arg(&w.config)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut r = Running(child);
    let until = Instant::now() + Duration::from_secs(60);
    // Our server answers only after it wrote the admin token; a port that
    // answers before that is someone else's.
    loop {
        if let Some(st) = r.0.try_wait().unwrap() {
            panic!("the server exited: {st}");
        }
        let up = TcpStream::connect(w.api).is_ok() && w.data.join("admin.token").exists();
        if up {
            break;
        }
        assert!(Instant::now() < until, "the API did not come up");
        std::thread::sleep(Duration::from_millis(50));
    }
    r
}

fn token(w: &World) -> String {
    std::fs::read_to_string(w.data.join("admin.token"))
        .unwrap()
        .trim()
        .to_string()
}

/// One HTTP/1.1 request; the status and the body.
fn raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        req += &format!("{k}: {v}\r\n");
    }
    if !body.is_empty() {
        req += &format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    req += "\r\n";
    req += body;
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let status = out[9..12].parse().unwrap();
    let body = out.split_once("\r\n\r\n").map_or("", |x| x.1).to_string();
    (status, body)
}

struct Api<'a> {
    w: &'a World,
    host: String,
    auth: String,
}

impl<'a> Api<'a> {
    fn new(w: &'a World) -> Self {
        Self {
            w,
            host: w.api.to_string(),
            auth: format!("Bearer {}", token(w)),
        }
    }

    fn call(&self, method: &str, path: &str, body: &str) -> (u16, serde_json::Value) {
        let (st, b) = raw(
            self.w.api,
            method,
            &format!("/api/v1{path}"),
            &[("Host", &self.host), ("Authorization", &self.auth)],
            body,
        );
        (
            st,
            serde_json::from_str(&b).unwrap_or(serde_json::Value::Null),
        )
    }

    fn ok(&self, method: &str, path: &str, body: &str) -> serde_json::Value {
        let (st, v) = self.call(method, path, body);
        assert_eq!(st, 200, "{method} {path}: {v}");
        v
    }
}

/// `GET http://127.0.0.1:<site>/` through the proxy.
fn through_proxy(proxy: SocketAddr, site: SocketAddr) -> Result<String, std::io::Error> {
    through_proxy_path(proxy, site, "/")
}

fn through_proxy_path(
    proxy: SocketAddr,
    site: SocketAddr,
    path: &str,
) -> Result<String, std::io::Error> {
    let mut s = TcpStream::connect(proxy)?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    s.write_all(
        format!("GET http://{site}{path} HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )?;
    let mut out = String::new();
    s.read_to_string(&mut out)?;
    Ok(out)
}

/// A site that answers every request with "hello from the site".
fn site() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = "hello from the site";
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    addr
}

#[test]
fn the_api_checks_every_request() {
    let w = world("");
    let _s = start(&w);
    let t = format!("Bearer {}", token(&w));
    let host = w.api.to_string();
    let path = "/api/v1/status";
    // Control: the right host and token pass.
    assert_eq!(
        raw(
            w.api,
            "GET",
            path,
            &[("Host", &host), ("Authorization", &t)],
            ""
        )
        .0,
        200
    );
    for alt in ["localhost", "[::1]"] {
        let h = format!("{alt}:{}", w.api.port());
        assert_eq!(
            raw(
                w.api,
                "GET",
                path,
                &[("Host", &h), ("Authorization", &t)],
                ""
            )
            .0,
            200,
            "{h}"
        );
    }
    let (st, body) = raw(w.api, "GET", path, &[("Host", &host)], "");
    assert_eq!(st, 401);
    assert!(body.contains("admin token"), "{body}");
    let wrong = format!("Bearer {}", "0".repeat(64));
    assert_eq!(
        raw(
            w.api,
            "GET",
            path,
            &[("Host", &host), ("Authorization", &wrong)],
            ""
        )
        .0,
        401
    );
    // A web page: it has an Origin, or (DNS rebinding) its own host name.
    let (st, body) = raw(
        w.api,
        "GET",
        path,
        &[
            ("Host", &host),
            ("Authorization", &t),
            ("Origin", "https://evil.example"),
        ],
        "",
    );
    assert_eq!(st, 403);
    assert!(body.contains("web pages"), "{body}");
    let evil = format!("evil.example:{}", w.api.port());
    assert_eq!(
        raw(
            w.api,
            "GET",
            path,
            &[("Host", &evil), ("Authorization", &t)],
            ""
        )
        .0,
        403
    );
    assert_eq!(raw(w.api, "GET", path, &[("Authorization", &t)], "").0, 403);
    // Unknown paths are behind the checks too.
    assert_eq!(
        raw(w.api, "GET", "/api/v1/nope", &[("Host", &host)], "").0,
        401
    );
    assert_eq!(
        raw(
            w.api,
            "GET",
            "/api/v1/nope",
            &[("Host", &host), ("Authorization", &t)],
            ""
        )
        .0,
        404
    );
}

#[test]
fn the_proxy_stops_and_starts_while_the_api_stays_up() {
    let w = world("");
    let site = site();
    let _s = start(&w);
    let api = Api::new(&w);
    let st = api.ok("GET", "/status", "");
    assert_eq!(st["proxy"]["running"], true);
    assert_eq!(st["proxy"]["listen"], w.proxy.to_string());
    assert!(
        through_proxy(w.proxy, site)
            .unwrap()
            .ends_with("hello from the site")
    );

    let p = api.ok("POST", "/proxy/stop", "");
    assert_eq!(p["running"], false);
    assert!(
        TcpStream::connect(w.proxy).is_err(),
        "the proxy port still accepts"
    );
    // The API still answers, several times.
    for _ in 0..3 {
        assert_eq!(api.ok("GET", "/status", "")["proxy"]["running"], false);
    }
    assert_eq!(
        api.ok("POST", "/proxy/stop", "")["running"],
        false,
        "stop twice"
    );

    let p = api.ok("POST", "/proxy/start", "");
    assert_eq!(p["running"], true);
    assert!(
        through_proxy(w.proxy, site)
            .unwrap()
            .ends_with("hello from the site")
    );
    assert_eq!(
        api.ok("POST", "/proxy/start", "")["running"],
        true,
        "start twice"
    );
}

#[test]
fn the_mode_changes_at_once_and_survives_a_proxy_restart() {
    let w = world("");
    let site = site();
    let _s = start(&w);
    let api = Api::new(&w);
    assert_eq!(api.ok("GET", "/mode", "")["mode"], "live");
    assert_eq!(
        api.ok("PUT", "/mode", r#"{"mode":"offline"}"#)["mode"],
        "offline"
    );
    // Offline: nothing reaches the site; the proxy answers itself.
    let r = through_proxy(w.proxy, site).unwrap();
    assert!(!r.contains("hello from the site"), "{r}");
    api.ok("POST", "/proxy/stop", "");
    api.ok("POST", "/proxy/start", "");
    assert_eq!(
        api.ok("GET", "/status", "")["proxy"]["mode"]["mode"],
        "offline"
    );
    assert!(
        !through_proxy(w.proxy, site)
            .unwrap()
            .contains("hello from the site")
    );
    // Control: back to live, the site answers again.
    api.ok("PUT", "/mode", r#"{"mode":"live"}"#);
    assert!(
        through_proxy(w.proxy, site)
            .unwrap()
            .ends_with("hello from the site")
    );
    let tt = api.ok(
        "PUT",
        "/mode",
        r#"{"mode":"time-travel","as_of":1767225600000}"#,
    );
    assert_eq!(tt["as_of"], 1_767_225_600_000_i64);
    assert_eq!(api.call("PUT", "/mode", r#"{"mode":"sideways"}"#).0, 400);
}

fn add(store: &Store, url: &str, at: i64) -> i64 {
    let mut b = store.batch();
    let mut m = Manifest::new(url.to_string(), at);
    let h = b.put(format!("page {url} {at}").as_bytes()).unwrap();
    m.exchanges.push(Exchange {
        started_at: at,
        method: "GET".into(),
        url: url.into(),
        request_headers: vec![],
        request_body: None,
        status: 200,
        response_headers: vec![],
        response_body: Some(h),
        body_note: None,
    });
    b.commit(&m).unwrap()
}

#[test]
fn captures_come_in_pages_and_go_to_the_trash() {
    let w = world("");
    let ids: Vec<i64> = {
        let store = Store::open(w.data.join("store")).unwrap();
        (0..250)
            .map(|i| {
                let site = if i % 5 == 0 { "b" } else { "a" };
                add(
                    &store,
                    &format!("https://{site}.example/{i}"),
                    1_700_000_000_000 + i,
                )
            })
            .collect()
    };
    let _s = start(&w);
    let api = Api::new(&w);
    assert_eq!(api.ok("GET", "/status", "")["store"]["captures"], 250);

    // Three pages of 100, 100 and 50, newest first, with no gap or repeat.
    let mut seen = Vec::new();
    let mut before = String::new();
    let mut pages = 0;
    loop {
        let p = api.ok("GET", &format!("/captures?limit=100{before}"), "");
        pages += 1;
        seen.extend(
            p["captures"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["id"].as_i64().unwrap()),
        );
        match p["next"].as_i64() {
            Some(n) => before = format!("&before={n}"),
            None => break,
        }
    }
    let mut want = ids.clone();
    want.reverse();
    assert_eq!(seen, want);
    assert_eq!(pages, 3);
    let b = api.ok("GET", "/captures?prefix=https://b.example/&limit=1000", "");
    assert_eq!(b["captures"].as_array().unwrap().len(), 50);
    assert!(b["next"].is_null());
    assert_eq!(api.call("GET", "/captures?limit=0", "").0, 400);
    assert_eq!(api.call("GET", "/captures?limit=1001", "").0, 400);
    assert_eq!(api.call("GET", "/captures?colour=red", "").0, 400);

    let id = ids[7];
    let c = api.ok("GET", &format!("/captures/{id}"), "");
    assert_eq!(c["page_url"], "https://a.example/7");
    assert!(c.get("trashed_at").is_none());
    let t = api.ok("DELETE", &format!("/captures/{id}"), "");
    assert!(t["trashed_at"].as_i64().unwrap() > 0);
    assert_eq!(api.ok("GET", "/status", "")["store"]["trashed"], 1);
    let all = api.ok("GET", "/captures?limit=1000", "");
    assert_eq!(all["captures"].as_array().unwrap().len(), 249);
    assert!(
        all["captures"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != id)
    );
    // Shown by id while in the trash; then restored.
    assert!(api.ok("GET", &format!("/captures/{id}"), "")["trashed_at"].is_i64());
    assert!(
        api.ok("POST", &format!("/captures/{id}/restore"), "")
            .get("trashed_at")
            .is_none()
    );
    assert_eq!(
        api.ok("GET", "/captures?limit=1000", "")["captures"]
            .as_array()
            .unwrap()
            .len(),
        250
    );
    assert_eq!(api.call("GET", "/captures/999999", "").0, 404);
    assert_eq!(api.call("DELETE", "/captures/999999", "").0, 404);
}

/// Content type and body for a path.
type Answer = Arc<dyn Fn(&str) -> (String, String) + Send + Sync>;

/// Plain HTTP sites: a page on one, its stylesheet on another ("CDN").
/// Each counts the requests it saw.
fn page_and_cdn() -> (SocketAddr, SocketAddr, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let serve = |l: TcpListener, hits: Arc<AtomicUsize>, f: Answer| {
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split(' ').nth(1).unwrap_or("/").to_string();
                let (ct, body) = f(&path);
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
    };
    let cdn = TcpListener::bind("127.0.0.1:0").unwrap();
    let cdn_addr = cdn.local_addr().unwrap();
    serve(
        cdn,
        hits.clone(),
        Arc::new(|_| ("text/css".into(), "p{color:red}".into())),
    );
    let page = TcpListener::bind("127.0.0.1:0").unwrap();
    let page_addr = page.local_addr().unwrap();
    serve(
        page,
        hits.clone(),
        Arc::new(move |_| {
            (
                "text/html".into(),
                format!(
                    "<html><head><link rel=stylesheet href=\"http://{cdn_addr}/s.css\"></head><body>marked page</body></html>"
                ),
            )
        }),
    );
    (page_addr, cdn_addr, hits)
}

#[test]
fn a_marked_page_is_recorded_without_a_rule_and_replays_offline() {
    let w = world("");
    let (page, cdn, hits) = page_and_cdn();
    let _s = start(&w);
    let api = Api::new(&w);
    let url = format!("http://{page}/");
    let body = format!(r#"{{"url":"{url}","private_network":true}}"#);

    // Controls: private addresses need the flag; a stopped proxy or a mode
    // that does not record refuse; so does a bad URL.
    let (st, v) = api.call("POST", "/marks", &format!(r#"{{"url":"{url}"}}"#));
    assert_eq!(st, 400, "{v}");
    assert!(v["error"].as_str().unwrap().contains("private network"));
    assert_eq!(
        api.call(
            "POST",
            "/marks",
            r#"{"url":"ftp://x/","private_network":true}"#
        )
        .0,
        400
    );
    api.ok("POST", "/proxy/stop", "");
    assert_eq!(api.call("POST", "/marks", &body).0, 409);
    api.ok("POST", "/proxy/start", "");
    api.ok("PUT", "/mode", r#"{"mode":"offline"}"#);
    assert_eq!(api.call("POST", "/marks", &body).0, 409);
    api.ok("PUT", "/mode", r#"{"mode":"live"}"#);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the controls fetched nothing"
    );
    assert_eq!(api.ok("GET", "/status", "")["store"]["captures"], 0);

    let r = api.ok("POST", "/marks", &body);
    assert_eq!(r["status"], 200);
    assert_eq!(r["files"], 1, "{r}");
    assert_eq!(r["capture"]["page_url"], url);
    let id = r["capture"]["id"].as_i64().unwrap();
    let list = api.ok("GET", "/captures", "");
    assert_eq!(list["captures"][0]["id"], id);

    // Offline: the page and the CDN file come from the archive.
    api.ok("PUT", "/mode", r#"{"mode":"offline"}"#);
    let seen = hits.load(Ordering::SeqCst);
    assert_eq!(seen, 2);
    let p = through_proxy(w.proxy, page).unwrap();
    assert!(p.contains("marked page"), "{p}");
    let c = through_proxy_path(w.proxy, cdn, "/s.css").unwrap();
    assert!(c.ends_with("p{color:red}"), "{c}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        seen,
        "nothing reached the sites offline"
    );
    // Control: a page that was not marked is not there.
    let other = through_proxy_path(w.proxy, page, "/other").unwrap();
    assert!(!other.contains("marked page"), "{other}");
}

#[test]
fn below_the_reserve_pages_load_but_are_not_kept() {
    // A reserve larger than any disk: recording is stopped from the start.
    let w = world("[store]\nreserve = \"1000TB\"");
    let (page, _cdn, hits) = page_and_cdn();
    let _s = start(&w);
    let api = Api::new(&w);
    let st = api.ok("GET", "/status", "")["store"].clone();
    assert_eq!(st["recording"], false, "{st}");
    assert_eq!(st["reserve_bytes"], 1_000_000_000_000_000_u64);
    assert!(st["free_bytes"].as_u64().unwrap() > 0);
    let url = format!("http://{page}/");
    let r = api.ok(
        "POST",
        "/marks",
        &format!(r#"{{"url":"{url}","private_network":true}}"#),
    );
    assert_eq!(r["status"], 200, "the page still loads");
    assert!(r["capture"].is_null(), "{r}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let st = api.ok("GET", "/status", "");
    assert_eq!(st["store"]["captures"], 0);
    assert_eq!(st["proxy"]["not_recorded_reserve"], 2);
    // Through the proxy as a browser would: the answer arrives.
    assert!(
        through_proxy(w.proxy, page)
            .unwrap()
            .contains("marked page")
    );
}

#[test]
fn a_second_server_on_the_same_data_is_refused() {
    let w = world("");
    let _s = start(&w);
    let out = Command::new(EXE)
        .args(["run", "--config"])
        .arg(&w.config)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("in use by another process"), "{e}");
}

#[test]
fn a_taken_proxy_port_leaves_the_api_up() {
    let w = world("");
    let hold = TcpListener::bind(w.proxy).unwrap();
    let _s = start(&w);
    let api = Api::new(&w);
    assert_eq!(api.ok("GET", "/status", "")["proxy"]["running"], false);
    let (st, v) = api.call("POST", "/proxy/start", "");
    assert_eq!(st, 500);
    assert!(
        v["error"].as_str().unwrap().contains("cannot listen"),
        "{v}"
    );
    drop(hold);
    assert_eq!(api.ok("POST", "/proxy/start", "")["running"], true);
}

#[test]
fn unsafe_configs_do_not_start() {
    let w = world("");
    let text = std::fs::read_to_string(&w.config).unwrap().replace(
        &format!("listen = \"{}\"", w.api),
        &format!("listen = \"0.0.0.0:{}\"", w.api.port()),
    );
    std::fs::write(&w.config, text).unwrap();
    let out = Command::new(EXE)
        .args(["run", "--config"])
        .arg(&w.config)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback only"));
    let chk = Command::new(EXE)
        .args(["config", "check"])
        .arg(&w.config)
        .output()
        .unwrap();
    assert_eq!(chk.status.code(), Some(1));
    assert!(!w.data.exists(), "nothing was created");
}

#[cfg(unix)]
#[test]
fn sigterm_stops_the_server_cleanly() {
    let w = world("");
    let mut s = start(&w);
    let pid = s.0.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let until = Instant::now() + Duration::from_secs(30);
    let code = loop {
        if let Some(st) = s.0.try_wait().unwrap() {
            break st.code();
        }
        assert!(Instant::now() < until, "still running after SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(code, Some(0));
    assert!(TcpStream::connect(w.api).is_err());
    assert!(TcpStream::connect(w.proxy).is_err());
    // The store was closed: it opens here.
    Store::open(w.data.join("store")).unwrap();
}
