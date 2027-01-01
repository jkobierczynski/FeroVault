// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2b: the HTTP crawler through the proxy, against a local test site.
//! "Done when": a crawl of a local test site is resumable and polite.

#[path = "../../proxy/tests/common/mod.rs"]
mod common;
use common::*;

use ferovault_crawler::{Crawler, FetchConfig, HttpSampler, Report};
use tokio::sync::watch;

/// Every request the site saw, with when.
type Log = Arc<Mutex<Vec<(Instant, String, HashMap<String, String>)>>>;

/// A small site. `/b` answers 503 (Retry-After: 1) the first time.
fn route(log: Log) -> Route {
    let b_calls = Arc::new(AtomicUsize::new(0));
    Arc::new(move |r: &Req| {
        log.lock()
            .unwrap()
            .push((Instant::now(), r.path.clone(), r.headers.clone()));
        let page = |links: &[&str], extra: &str| {
            let a: String = links
                .iter()
                .map(|l| format!("<a href=\"{l}\">{l}</a>"))
                .collect();
            html(&format!(
                "<html><head>{extra}</head><body>{a}</body></html>"
            ))
        };
        match r.path.as_str() {
            "/robots.txt" => Resp::Full {
                status: 200,
                headers: vec![("content-type", "text/plain".into())],
                body: b"User-agent: *\nDisallow: /private/\n".to_vec(),
            },
            "/" => page(
                &[
                    "/a",
                    "/b",
                    "/private/x",
                    "/deep/1",
                    "/gone",
                    "/moved#frag",
                    "mailto:x@y",
                ],
                "<link rel=stylesheet href=/s.css><img src=/i.png>",
            ),
            "/a" => page(&["/", "/a2"], ""),
            "/a2" => page(&["/a3"], ""),
            "/b" if b_calls.fetch_add(1, Ordering::SeqCst) == 0 => Resp::Full {
                status: 503,
                headers: vec![("retry-after", "1".into())],
                body: b"busy".to_vec(),
            },
            "/b" => page(&[], ""),
            "/deep/1" => page(&["/deep/2"], ""),
            "/deep/2" => page(&["/deep/3"], ""),
            "/moved" => Resp::Full {
                status: 301,
                headers: vec![("location", "/target".into())],
                body: vec![],
            },
            "/target" => page(&[], ""),
            "/s.css" => Resp::Full {
                status: 200,
                headers: vec![("content-type", "text/css".into())],
                body: b"body{}".to_vec(),
            },
            "/i.png" => Resp::Full {
                status: 200,
                headers: vec![("content-type", "image/png".into())],
                body: vec![1; 100],
            },
            _ => Resp::Full {
                status: 404,
                headers: vec![("content-type", "text/html".into())],
                body: b"<p>gone</p>".to_vec(),
            },
        }
    })
}

fn rules(port: u16, extra: &str) -> Arc<RuleSet> {
    rule_set(&format!(
        r#"
[[rule]]
name = "site"
include = ["https://localhost:{port}/**"]
[rule.crawl]
start = ["https://localhost:{port}/"]
depth = 2
{extra}
"#
    ))
}

struct World {
    s: Setup,
    site: Site,
    log: Log,
    rules: Arc<RuleSet>,
    db: std::path::PathBuf,
}

async fn world(extra: &str) -> World {
    let public = ca("public");
    let log: Log = Default::default();
    let site = site(public.clone(), route(log.clone())).await;
    let rules = rules(site.port, extra);
    let r = rules.clone();
    let s = setup(&public, move |c| c.rules = r).await;
    let db = s._dir.path().join("crawl.db");
    World {
        s,
        site,
        log,
        rules,
        db,
    }
}

impl World {
    fn crawler(&self) -> Crawler {
        let cfg = FetchConfig::new(
            self.s.proxy.addr(),
            self.s.interception.cert().der().clone(),
            self.s.proxy.crawler_token(),
        );
        Crawler::open(&self.db, cfg, self.rules.clone()).unwrap()
    }

    fn paths(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .map(|(_, p, _)| p.clone())
            .collect()
    }

    async fn page_urls(&self) -> Vec<String> {
        self.s.proxy.flush(Duration::from_secs(5)).await;
        let mut v: Vec<String> = self
            .s
            .store
            .captures()
            .unwrap()
            .iter()
            .map(|c| self.s.store.manifest(c.id).unwrap().page_url)
            .map(|u| u.replace(&format!("https://localhost:{}", self.site.port), ""))
            .collect();
        v.sort();
        v
    }
}

fn no_stop() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    std::mem::forget(tx);
    rx
}

/// Shortest gap between two requests to the site.
fn min_gap(w: &World) -> Duration {
    let log = w.log.lock().unwrap();
    log.windows(2).map(|p| p[1].0 - p[0].0).min().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn crawl_is_polite_and_complete() {
    let w = world(
        r#"rate = "10/s"
private_network = true"#,
    )
    .await;
    let c = w.crawler();
    let job = c.start("site").unwrap();
    let r = c.run(job, no_stop()).await.unwrap();
    let paths = w.paths();
    // robots.txt once, first; the disallowed page never.
    assert_eq!(paths[0], "/robots.txt");
    assert_eq!(paths.iter().filter(|p| *p == "/robots.txt").count(), 1);
    assert!(
        !paths.iter().any(|p| p.starts_with("/private")),
        "{paths:?}"
    );
    // Depth 2: /deep/2 yes, /deep/3 and /a3 no.
    assert!(paths.contains(&"/deep/2".to_owned()));
    assert!(
        !paths.iter().any(|p| p == "/deep/3" || p == "/a3"),
        "{paths:?}"
    );
    // The page's files, each once; / only once despite the link back.
    for p in ["/s.css", "/i.png", "/"] {
        assert_eq!(
            paths.iter().filter(|x| *x == p).count(),
            1,
            "{p} in {paths:?}"
        );
    }
    // Rate 10/s: no two requests closer than 100 ms (some slack for timer
    // rounding).
    let gap = min_gap(&w);
    assert!(gap >= Duration::from_millis(95), "min gap {gap:?}");
    // 503 with Retry-After: 1 -> the host waits a second, then /b is fetched.
    let log = w.log.lock().unwrap().clone();
    let b: Vec<Instant> = log
        .iter()
        .filter(|(_, p, _)| p == "/b")
        .map(|(t, _, _)| *t)
        .collect();
    assert_eq!(b.len(), 2);
    let after_503 = log.iter().find(|(t, _, _)| *t > b[0]).unwrap().0;
    assert!(
        after_503 - b[0] >= Duration::from_millis(990),
        "{:?}",
        after_503 - b[0]
    );
    // What the site saw: our user agent, and never the crawler token.
    for (_, p, h) in &log {
        assert!(h["user-agent"].starts_with("FeroVault/"), "{p}");
        assert!(!h.contains_key("x-ferovault-crawler"), "{p}");
    }
    assert_eq!(
        r,
        Report {
            pages: 9,
            requisites: 2,
            backoffs: 1,
            failed: 0,
            robots_skipped: 1,
            private_refused: 0,
            chromium_pages: 0,
            // Pages answered 2xx are compared: not /gone (404) or /moved (301).
            changed: 7,
            unchanged: 0,
            stopped: false,
            ..Report::default()
        }
    );
    assert!(c.progress(job).unwrap().finished);
    // Recorded through the proxy: every page, with its files in the front
    // page's capture. robots.txt and the 503 are not captures.
    assert_eq!(
        w.page_urls().await,
        vec![
            "/", "/a", "/a2", "/b", "/deep/1", "/deep/2", "/gone", "/moved", "/target"
        ]
    );
    let front =
        w.s.store
            .captures()
            .unwrap()
            .into_iter()
            .map(|c| w.s.store.manifest(c.id).unwrap())
            .find(|m| m.page_url.ends_with(&format!("{}/", w.site.port)))
            .unwrap();
    let mut urls: Vec<String> = front
        .exchanges
        .iter()
        .map(|e| e.url.rsplit('/').next().unwrap().to_owned())
        .collect();
    urls.sort();
    assert_eq!(urls, vec!["", "i.png", "s.css"]);
    assert_eq!(front.rule.as_deref(), Some("site"));
}

/// Controls: with robots = false the disallowed page is fetched, and with a
/// high rate requests come closer than 100 ms. So the checks above can fail.
#[tokio::test(flavor = "multi_thread")]
async fn controls_robots_off_and_fast_rate() {
    let w = world(
        r#"rate = "1000/s"
robots = false
private_network = true"#,
    )
    .await;
    let c = w.crawler();
    let job = c.start("site").unwrap();
    let r = c.run(job, no_stop()).await.unwrap();
    let paths = w.paths();
    assert!(paths.contains(&"/private/x".to_owned()), "{paths:?}");
    assert!(!paths.contains(&"/robots.txt".to_owned()));
    assert_eq!(r.robots_skipped, 0);
    let gap = min_gap(&w);
    assert!(gap < Duration::from_millis(95), "min gap {gap:?}");
    println!("control: min gap {gap:?} at 1000/s");
}

#[tokio::test(flavor = "multi_thread")]
async fn crawl_resumes_after_restart() {
    let w = world(
        r#"rate = "20/s"
private_network = true"#,
    )
    .await;
    let job = {
        let c = Arc::new(w.crawler());
        let job = c.start("site").unwrap();
        let c2 = c.clone();
        let task = tokio::spawn(async move { c2.run(job, no_stop()).await });
        // Kill the crawl mid-way, as a crash would (no clean stop).
        while w.paths().len() < 5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        task.abort();
        let _ = task.await;
        job
    };
    let before = w.paths().len();
    let c = w.crawler();
    assert_eq!(c.unfinished().unwrap(), vec![(job, "site".to_owned())]);
    let done_before: Vec<String> = c
        .notes(job, "done")
        .unwrap()
        .into_iter()
        .map(|(u, _)| u.replace(&format!("https://localhost:{}", w.site.port), ""))
        .collect();
    assert!(done_before.len() >= 3, "{done_before:?}");
    let r = c.run(job, no_stop()).await.unwrap();
    assert!(!r.stopped);
    let after: Vec<String> = w.paths()[before..].to_vec();
    // Nothing fetched before the restart is fetched again (robots.txt is
    // asked again).
    for p in &done_before {
        assert!(
            !after.contains(p),
            "{p} fetched again after restart: {after:?}"
        );
    }
    // The crawl completes as if uninterrupted.
    assert!(c.progress(job).unwrap().finished);
    assert!(c.unfinished().unwrap().is_empty());
    assert_eq!(
        w.page_urls().await,
        vec![
            "/", "/a", "/a2", "/b", "/deep/1", "/deep/2", "/gone", "/moved", "/target"
        ]
    );
    // At most the one request in flight at the kill is repeated.
    let all = w.paths();
    let pages = all.iter().filter(|p| *p != "/robots.txt").count();
    assert!(pages <= 12 + 1, "{all:?}");
    println!(
        "resume: {} requests before the kill, {} after",
        before,
        after.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn private_addresses_are_refused_unless_allowed() {
    let w = world("").await;
    let c = w.crawler();
    let job = c.start("site").unwrap();
    let r = c.run(job, no_stop()).await.unwrap();
    assert_eq!(r.private_refused, 1);
    assert_eq!(r.pages, 0);
    assert!(w.paths().is_empty(), "nothing reached the site");
    assert_eq!(
        c.notes(job, "skipped").unwrap()[0].1,
        "private network address"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_request_ends_the_run_and_it_can_continue() {
    let w = world(
        r#"rate = "20/s"
private_network = true"#,
    )
    .await;
    let c = Arc::new(w.crawler());
    let job = c.start("site").unwrap();
    let (tx, rx) = watch::channel(false);
    let c2 = c.clone();
    let task = tokio::spawn(async move { c2.run(job, rx).await });
    while w.paths().len() < 3 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tx.send(true).unwrap();
    let r = task.await.unwrap().unwrap();
    assert!(r.stopped);
    assert!(!c.progress(job).unwrap().finished);
    let r2 = c.run(job, no_stop()).await.unwrap();
    assert!(!r2.stopped);
    assert_eq!(r.pages + r2.pages, 9);
}

#[tokio::test(flavor = "multi_thread")]
async fn dry_run_sample_goes_through_the_proxy_without_recording() {
    let w = world(
        r#"rate = "50/s"
max_pages = 100
private_network = true"#,
    )
    .await;
    let cfg = FetchConfig::new(
        w.s.proxy.addr(),
        w.s.interception.cert().der().clone(),
        w.s.proxy.crawler_token(),
    );
    let rules = w.rules.clone();
    let sample = tokio::task::spawn_blocking(move || {
        let crawl = rules
            .rule(rules.find("site").unwrap())
            .crawl
            .clone()
            .unwrap();
        let mut s =
            HttpSampler::new(ferovault_crawler::Fetcher::new(cfg).unwrap(), &crawl).unwrap();
        ferovault_rules::dry_run(&rules, "site", vec![], Some((&mut s, 4)))
            .unwrap()
            .sample
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(sample.fetched, 4);
    assert_eq!(sample.estimated_pages, 100);
    assert!(sample.estimated_bytes > 0);
    let paths = w.paths();
    assert!(paths.contains(&"/".to_owned()) && paths.contains(&"/robots.txt".to_owned()));
    assert!(!paths.iter().any(|p| p.starts_with("/private")));
    assert!(w.page_urls().await.is_empty(), "the sample is not archived");
}

/// Control for the token: the same request without it is recorded, and a
/// wrong token does not switch recording off.
#[tokio::test(flavor = "multi_thread")]
async fn no_record_needs_the_token() {
    let w = world("private_network = true").await;
    let root = w.s.interception.clone();
    for (path, token) in [
        ("/a", format!("{} no-record", w.s.proxy.crawler_token())),
        ("/a2", "wrong no-record".to_owned()),
        ("/b", String::new()),
    ] {
        let mut h = vec![("sec-fetch-dest", "document")];
        if !token.is_empty() {
            h.push(("x-ferovault-crawler", token.as_str()));
        }
        let g = get(
            w.s.proxy.addr(),
            "localhost",
            w.site.port,
            &root,
            "GET",
            path,
            &h,
            b"",
        )
        .await
        .unwrap();
        assert!(g.status == 200 || g.status == 503);
    }
    // /b answered 503 to a browser: recorded (only the crawler's are not).
    assert_eq!(w.page_urls().await, vec!["/a2", "/b"]);
    for (_, p, h) in w.log.lock().unwrap().iter() {
        assert!(!h.contains_key("x-ferovault-crawler"), "{p}");
    }
}
