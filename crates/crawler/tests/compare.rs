// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2e in the crawler: conditional requests, hash and text comparison
//! between runs, recorded changes and noise suggestions.

#[path = "../../proxy/tests/common/mod.rs"]
mod common;
use common::*;

use ferovault_crawler::{Crawler, FetchConfig, Report};
use tokio::sync::watch;

type Log = Arc<Mutex<Vec<(String, HashMap<String, String>, u16)>>>;

/// Each run is one visit per page; `visit` counts the runs (from the front
/// page's requests).
fn route(log: Log) -> Route {
    let visit = Arc::new(AtomicUsize::new(0));
    Arc::new(move |r: &Req| {
        let page = |body: &str| html(&format!("<html><body>{body}</body></html>"));
        let n = visit.load(Ordering::SeqCst);
        let resp = match r.path.as_str() {
            "/robots.txt" => Resp::Full {
                status: 404,
                headers: vec![],
                body: vec![],
            },
            "/" => {
                visit.fetch_add(1, Ordering::SeqCst);
                if r.headers.get("if-none-match").map(String::as_str) == Some("\"v1\"") {
                    Resp::Full {
                        status: 304,
                        headers: vec![("etag", "\"v1\"".into())],
                        body: vec![],
                    }
                } else {
                    Resp::Full {
                        status: 200,
                        headers: vec![
                            ("content-type", "text/html".into()),
                            ("etag", "\"v1\"".into()),
                        ],
                        body: b"<html><body><a href=/a>a</a> <a href=/news>news</a> \
                                <a href=/stock>stock</a> <a href=/scripted>s</a> \
                                <a href=/file.bin>file</a></body></html>"
                            .to_vec(),
                    }
                }
            }
            "/a" => page("<p>A page that never changes.</p>"),
            // Clock and ad change on every visit; the article does not.
            "/news" => page(&format!(
                "<p>Updated <time>{n}:00</time></p><article>Firmware 2.1 is out.</article>\
                 <div class=\"ad\">Offer number {n}</div>"
            )),
            // Sold out until the third run.
            "/stock" => page(if n >= 3 {
                "<h1>Router</h1><div id=\"stock\">In stock</div>"
            } else {
                "<h1>Router</h1><div id=\"stock\">Sold out</div>"
            }),
            // Only a script changes.
            "/scripted" => page(&format!(
                "<p>Same words.</p><script>var visit = {n};</script>"
            )),
            "/file.bin" => Resp::Full {
                status: 200,
                headers: vec![("content-type", "application/octet-stream".into())],
                body: vec![7; 256],
            },
            _ => Resp::Full {
                status: 404,
                headers: vec![],
                body: vec![],
            },
        };
        let status = match &resp {
            Resp::Full { status, .. } => *status,
            _ => 0,
        };
        log.lock()
            .unwrap()
            .push((r.path.clone(), r.headers.clone(), status));
        resp
    })
}

struct World {
    s: Setup,
    site: Site,
    log: Log,
    crawler: Crawler,
}

async fn world(compare: &str) -> World {
    let public = ca("public");
    let log: Log = Default::default();
    let site = site(public.clone(), route(log.clone())).await;
    let rules = rule_set(&format!(
        r#"
[[rule]]
name = "site"
include = ["https://localhost:{p}/**"]
[rule.crawl]
start = ["https://localhost:{p}/"]
depth = 1
rate = "100/s"
private_network = true
[rule.compare]
ignore = ["time"]
alert_at = "5%"
{compare}
"#,
        p = site.port
    ));
    let r = rules.clone();
    let s = setup(&public, move |c| c.rules = r).await;
    let cfg = FetchConfig::new(
        s.proxy.addr(),
        s.interception.cert().der().clone(),
        s.proxy.crawler_token(),
    );
    let crawler = Crawler::open(s._dir.path().join("crawl.db"), cfg, rules).unwrap();
    World {
        s,
        site,
        log,
        crawler,
    }
}

impl World {
    async fn run(&self) -> (Report, Vec<ferovault_crawler::ChangeRecord>) {
        let job = self.crawler.start("site").unwrap();
        let (tx, rx) = watch::channel(false);
        let r = self.crawler.run(job, rx).await.unwrap();
        drop(tx);
        // Runs are far apart in use; here they are seconds apart, inside
        // the recorder's page grouping window, so write each run's pages.
        self.s.proxy.flush(Duration::from_secs(5)).await;
        (r, self.crawler.changes(job).unwrap())
    }

    fn path(&self, url: &str) -> String {
        url.replace(&format!("https://localhost:{}", self.site.port), "")
    }

    /// Captures of a page in the store.
    async fn captures_of(&self, path: &str) -> usize {
        self.s.proxy.flush(Duration::from_secs(5)).await;
        let want = format!("https://localhost:{}{path}", self.site.port);
        self.s
            .store
            .captures()
            .unwrap()
            .iter()
            .filter(|c| self.s.store.manifest(c.id).unwrap().page_url == want)
            .count()
    }
}

fn counts(r: &Report) -> (u64, u64, u64, u64, u64, u64) {
    (
        r.changed,
        r.unchanged,
        r.unchanged_conditional,
        r.unchanged_hash,
        r.unchanged_text,
        r.significant,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn runs_compare_with_the_last_one() {
    let w = world("").await;
    // Run 1: every page is new.
    let (r, ch) = w.run().await;
    assert_eq!(counts(&r), (6, 0, 0, 0, 0, 0), "{r:?}");
    assert!(ch.is_empty());

    // Run 2: the front page answers 304 to If-None-Match, and its links are
    // still followed. /a, /stock and the file: same hash. /scripted: only
    // the script changed, same text. /news: the ad changed (the clock is
    // ignored).
    let (r, ch) = w.run().await;
    assert_eq!(counts(&r), (1, 5, 1, 3, 1, 1), "{r:?}");
    let front: Vec<(HashMap<String, String>, u16)> = w
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _, _)| p == "/")
        .map(|(_, h, s)| (h.clone(), *s))
        .collect();
    assert_eq!(front.len(), 2);
    assert!(!front[0].0.contains_key("if-none-match"));
    assert_eq!(
        front[1].0.get("if-none-match").map(String::as_str),
        Some("\"v1\"")
    );
    assert_eq!(front[1].1, 304);
    assert_eq!(ch.len(), 1);
    assert_eq!(w.path(&ch[0].url), "/news");
    assert_eq!(
        ch[0].diff,
        "changed 12.5% (2 of 16 words), significant\n@ div.ad\n- 1\n+ 2\nregions: div.ad\n",
        "the clock is ignored"
    );

    // Run 3: the stock changed; the ad again.
    let (r, ch) = w.run().await;
    assert_eq!(counts(&r).0, 2, "{r:?}");
    let stock = ch.iter().find(|c| w.path(&c.url) == "/stock").unwrap();
    assert_eq!(
        stock.diff,
        "changed 66.7% (4 of 6 words), significant\n@ #stock\n- Sold out\n+ In stock\nregions: #stock\n"
    );
    assert!(r.suggestions.is_empty());

    // Run 4: the ad changed in three checks in a row: suggest ignoring it.
    let (r, _) = w.run().await;
    let s: Vec<(String, String)> = r
        .suggestions
        .iter()
        .map(|(u, g)| (w.path(u), g.clone()))
        .collect();
    assert_eq!(s, vec![("/news".to_owned(), "div.ad".to_owned())]);
    assert_eq!(
        w.crawler.suggestions("site").unwrap().len(),
        1,
        "kept for the console"
    );
    // A 304 is not a capture: the front page was captured once in 4 runs,
    // the downloaded pages every run.
    assert_eq!(w.captures_of("/").await, 1);
    assert_eq!(w.captures_of("/a").await, 4);
}

/// Control: with `conditional = false` the front page is downloaded and
/// captured every run, and found unchanged by its hash instead.
#[tokio::test(flavor = "multi_thread")]
async fn control_without_conditional_requests() {
    let w = world("conditional = false").await;
    w.run().await;
    let (r, _) = w.run().await;
    assert_eq!((r.unchanged_conditional, r.unchanged_hash), (0, 4), "{r:?}");
    assert!(
        w.log
            .lock()
            .unwrap()
            .iter()
            .all(|(_, h, _)| !h.contains_key("if-none-match"))
    );
    assert_eq!(w.captures_of("/").await, 2);
}
