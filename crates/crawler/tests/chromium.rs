// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2c: the Chromium engine. "Done when": a JS test site is captured
//! by Chromium and a static one by HTTP; a fixture consent dialog is not in
//! the capture.
//!
//! The Chromium tests run when `$CHROME` names a binary, or when
//! `FEROVAULT_CHROMIUM=1` (then a missing Chromium is an error; CI sets it
//! where Chrome is installed). Otherwise they print a note and pass.

#[path = "../../proxy/tests/common/mod.rs"]
mod common;
use common::*;

use ferovault_crawler::{ChromiumConfig, Crawler, FetchConfig, Report, spki_pin};
use tokio::sync::watch;

type Log = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

const LONG: &str = "This page is plain HTML with enough text to read without any script. \
                    It talks about firmware updates, release notes and known issues at length, \
                    so the automatic engine keeps it on HTTP. More words follow here to pass \
                    the threshold comfortably: alpha beta gamma delta epsilon zeta eta theta.";

fn route(log: Log) -> Route {
    Arc::new(move |r: &Req| {
        log.lock()
            .unwrap()
            .push((r.path.clone(), r.headers.clone()));
        let full = |ct: &str, body: &[u8]| Resp::Full {
            status: 200,
            headers: vec![("content-type", ct.to_owned())],
            body: body.to_vec(),
        };
        match r.path.as_str() {
            "/robots.txt" => full("text/plain", b"User-agent: *\nAllow: /\n"),
            // A JavaScript app: nothing to read until the script runs.
            "/" => html(
                "<html><head><title>app</title></head><body><div id=app></div>\
                 <div style='height:5000px'></div><script src=/app.js></script></body></html>",
            ),
            "/app.js" => full(
                "text/javascript",
                br#"
fetch('/api/items').then(r => r.json()).then(items => {
  document.getElementById('app').innerHTML =
    items.map(i => `<a href="${i.href}">${i.name}</a>`).join(' ') +
    '<img srcset="/img/p1.png 1x, /img/p2.png 2x" src="/img/p1.png">';
});
let asked = false;
window.addEventListener('scroll', () => {
  if (!asked && window.innerHeight + window.scrollY >= document.body.scrollHeight - 50) {
    asked = true;
    fetch('/lazy.json');
  }
});
"#,
            ),
            "/api/items" => full(
                "application/json",
                br#"[{"href":"/item/1","name":"one"},{"href":"/static","name":"static"}]"#,
            ),
            "/item/1" | "/static" => html(&format!("<html><body><p>{LONG}</p></body></html>")),
            "/img/p1.png" | "/img/p2.png" => full("image/png", &[0u8; 64]),
            "/lazy.json" => full("application/json", b"{}"),
            // A consent dialog unless the consent cookie is there; OK sets it.
            "/news" => {
                let consented = r
                    .headers
                    .get("cookie")
                    .is_some_and(|c| c.contains("consent=yes"));
                let dialog = if consented {
                    ""
                } else {
                    "<div id=\"consent\">We use cookies. <button id=\"ok\" \
                     onclick=\"document.cookie='consent=yes; path=/'\">OK</button></div>"
                };
                html(&format!(
                    "<html><body>{dialog}<article>{LONG}</article></body></html>"
                ))
            }
            _ => Resp::Full {
                status: 404,
                headers: vec![("content-type", "text/html".into())],
                body: b"nf".to_vec(),
            },
        }
    })
}

struct World {
    s: Setup,
    site: Site,
    log: Log,
    rules: Arc<RuleSet>,
}

/// A site and a proxy; `crawl(port)` gives the rule's other crawl
/// settings.
async fn world(crawl: impl Fn(u16) -> String) -> World {
    let public = ca("public");
    let log: Log = Default::default();
    let site = site(public.clone(), route(log.clone())).await;
    let rules = rule_set(&format!(
        r#"
[[rule]]
name = "site"
include = ["https://localhost:{p}/**"]
[rule.crawl]
rate = "20/s"
private_network = true
{c}
"#,
        p = site.port,
        c = crawl(site.port)
    ));
    let r = rules.clone();
    let s = setup(&public, move |c| c.rules = r).await;
    World {
        s,
        site,
        log,
        rules,
    }
}

impl World {
    fn url(&self, p: &str) -> String {
        format!("https://localhost:{}{p}", self.site.port)
    }

    fn crawler(&self, chrome: Option<std::path::PathBuf>) -> Crawler {
        let cfg = FetchConfig::new(
            self.s.proxy.addr(),
            self.s.interception.cert().der().clone(),
            self.s.proxy.crawler_token(),
        );
        let c =
            Crawler::open(self.s._dir.path().join("crawl.db"), cfg, self.rules.clone()).unwrap();
        match chrome {
            Some(path) => {
                let pin = spki_pin(&self.s.leaves.get("localhost").unwrap().chain[0]).unwrap();
                let mut cc = ChromiumConfig::new(path, vec![pin]);
                // Linux CI runners (and this VPS) block the unprivileged
                // user namespaces Chromium's sandbox needs.
                cc.sandbox = !cfg!(target_os = "linux");
                c.with_chromium(cc)
            }
            None => c,
        }
    }

    async fn crawl(&self, chrome: Option<std::path::PathBuf>) -> Report {
        let c = self.crawler(chrome);
        let job = c.start("site").unwrap();
        let (tx, rx) = watch::channel(false);
        let r = c.run(job, rx).await.unwrap();
        drop(tx);
        for (u, n) in c.notes(job, "failed").unwrap() {
            println!("failed: {u}: {n}");
        }
        r
    }

    /// Requests the site saw for `path`, by user agent.
    fn agents(&self, path: &str) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, h)| h.get("user-agent").cloned().unwrap_or_default())
            .collect()
    }

    fn asked(&self, path: &str) -> bool {
        !self.agents(path).is_empty()
    }

    /// The capture of a page: its exchange URLs (paths) and the body of its
    /// final document.
    async fn capture(&self, page: &str) -> Option<(Vec<String>, String, String)> {
        self.s.proxy.flush(Duration::from_secs(5)).await;
        let want = self.url(page);
        let m = self
            .s
            .store
            .captures()
            .unwrap()
            .into_iter()
            .map(|c| self.s.store.manifest(c.id).unwrap())
            .find(|m| m.page_url == want)?;
        let prefix = self.url("");
        let mut paths: Vec<String> = m
            .exchanges
            .iter()
            .map(|e| e.url.replace(&prefix, ""))
            .collect();
        paths.sort();
        paths.dedup();
        let doc = m.exchanges.iter().rev().find(|e| e.url == want)?;
        let body = doc
            .response_body
            .map(|h| String::from_utf8_lossy(&self.s.store.get(&h).unwrap()).into_owned())
            .unwrap_or_default();
        let ua = header(doc, "user-agent")
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        Some((paths, body, ua))
    }
}

/// Chromium for the tests: `$CHROME`, or, with `FEROVAULT_CHROMIUM` set,
/// any Chromium found (and its absence is an error).
fn chrome() -> Option<std::path::PathBuf> {
    let required = std::env::var_os("FEROVAULT_CHROMIUM").is_some();
    if std::env::var_os("CHROME").is_none() && !required {
        eprintln!("set CHROME or FEROVAULT_CHROMIUM=1 to run the Chromium tests: skipping");
        return None;
    }
    match ChromiumConfig::find() {
        Some(p) => Some(p),
        None if required => {
            panic!("FEROVAULT_CHROMIUM is set but no Chromium was found; set CHROME")
        }
        None => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_engine_renders_the_js_site_and_keeps_static_pages_on_http() {
    let Some(chrome) = chrome() else { return };
    let w =
        world(|p| format!("engine = \"auto\"\nstart = [\"https://localhost:{p}/\"]\ndepth = 2"))
            .await;
    let r = w.crawl(Some(chrome)).await;
    println!("{r:?}");
    assert_eq!((r.pages, r.chromium_pages, r.failed), (3, 1, 0), "{r:?}");
    // The app page: fetched by HTTP first, then by Chromium.
    let ua = w.agents("/");
    assert_eq!(ua.len(), 2, "{ua:?}");
    assert!(
        ua[0].starts_with("FeroVault/") && ua[1].contains("Chrome"),
        "{ua:?}"
    );
    // Links only the script makes were found and crawled, by HTTP: those
    // pages have text.
    for p in ["/item/1", "/static"] {
        let ua = w.agents(p);
        assert_eq!(ua.len(), 1, "{p}: {ua:?}");
        assert!(ua[0].starts_with("FeroVault/"), "{p}: {ua:?}");
    }
    // Device pixel ratio 2 picks the 2x image; scrolling loaded lazy data.
    assert!(w.asked("/img/p2.png"), "2x image");
    assert!(!w.asked("/img/p1.png"), "1x image at ratio 2");
    assert!(w.asked("/lazy.json"), "scrolled to the end");
    // One capture for the app, with what the browser loaded, and the
    // rendered load as its page.
    let (paths, _, ua) = w.capture("/").await.unwrap();
    for p in ["/", "/app.js", "/api/items", "/img/p2.png", "/lazy.json"] {
        assert!(paths.contains(&p.to_owned()), "{p} not in {paths:?}");
    }
    assert!(ua.contains("Chrome"), "final document from Chromium: {ua}");
    let (paths, _, ua) = w.capture("/static").await.unwrap();
    assert_eq!(paths, vec!["/static"]);
    assert!(ua.starts_with("FeroVault/"));
    // The token never reached the site.
    for (p, h) in w.log.lock().unwrap().iter() {
        assert!(!h.contains_key("x-ferovault-crawler"), "{p}");
    }
}

/// Control: the HTTP engine alone does not see the app's content, so the
/// test above really needs Chromium.
#[tokio::test(flavor = "multi_thread")]
async fn control_http_only_misses_the_js_content() {
    let w = world(|p| format!("engine = \"http\"\nstart = [\"https://localhost:{p}/\"]")).await;
    // A browser is configured, but the rule says http.
    let r = w.crawl(chrome()).await;
    assert_eq!((r.pages, r.chromium_pages), (1, 0), "{r:?}");
    for p in ["/api/items", "/item/1", "/static", "/lazy.json"] {
        assert!(!w.asked(p), "{p}");
    }
    let (paths, _, _) = w.capture("/").await.unwrap();
    assert_eq!(paths, vec!["/", "/app.js"]);
}

/// Without a browser, `auto` stays on HTTP and `chromium` pages fail with
/// a note.
#[tokio::test(flavor = "multi_thread")]
async fn without_chromium() {
    let auto =
        world(|p| format!("engine = \"auto\"\nstart = [\"https://localhost:{p}/\"]\ndepth = 0"))
            .await;
    let r = auto.crawl(None).await;
    assert_eq!((r.pages, r.chromium_pages, r.failed), (1, 0, 0));
    let only =
        world(|p| format!("engine = \"chromium\"\nstart = [\"https://localhost:{p}/\"]")).await;
    let r = only.crawl(None).await;
    assert_eq!((r.pages, r.failed), (0, 1));
}

async fn news(crawl_extra: &str, chrome: Option<std::path::PathBuf>) -> (Report, String, World) {
    let w =
        world(|p| format!("start = [\"https://localhost:{p}/news\"]\ndepth = 0\n{crawl_extra}"))
            .await;
    let r = w.crawl(chrome).await;
    let (_, body, _) = w.capture("/news").await.unwrap();
    (r, body, w)
}

#[tokio::test(flavor = "multi_thread")]
async fn consent_dialog_is_not_in_the_capture() {
    // HTTP engine with a consent cookie: no browser needed.
    let (r, body, _) = news("engine = \"http\"\nconsent_cookie = \"consent=yes\"", None).await;
    assert_eq!(r.pages, 1);
    assert!(
        body.contains("<article>") && !body.contains("id=\"consent\""),
        "{body}"
    );
    // Control: without it the dialog is archived.
    let (_, body, _) = news("engine = \"http\"", None).await;
    assert!(body.contains("id=\"consent\""), "{body}");

    let Some(chrome) = chrome() else { return };
    // Chromium with the cookie.
    let (r, body, w) = news(
        "engine = \"chromium\"\nconsent_cookie = \"consent=yes\"",
        Some(chrome.clone()),
    )
    .await;
    assert_eq!((r.pages, r.chromium_pages), (1, 1), "{r:?}");
    assert!(!body.contains("id=\"consent\""), "{body}");
    assert_eq!(w.agents("/news").len(), 1);
    // Chromium with a dismiss click: the page is loaded again, and the
    // final load (the capture's page) has no dialog.
    let (r, body, w) = news(
        "engine = \"chromium\"\nconsent_click = \"#ok\"",
        Some(chrome.clone()),
    )
    .await;
    assert_eq!((r.pages, r.chromium_pages), (1, 1), "{r:?}");
    assert_eq!(w.agents("/news").len(), 2, "loaded, clicked, loaded again");
    assert!(
        body.contains("<article>") && !body.contains("id=\"consent\""),
        "{body}"
    );
    // Control: Chromium with neither keeps the dialog.
    let (_, body, _) = news("engine = \"chromium\"", Some(chrome)).await;
    assert!(body.contains("id=\"consent\""), "{body}");
}
