// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Alerts from crawl runs: which changes go to which sink, sent once,
//! failed sends tried again, and the feed keeping the latest.

#[path = "../../proxy/tests/common/mod.rs"]
mod common;
use common::*;

#[path = "../../compare/tests/sinks/mod.rs"]
mod sinks;

use ferovault_crawler::{Crawler, FetchConfig, MAX_ALERT_TRIES, Report};
use tokio::sync::watch;

/// `/news`: an ad that changes every run (12.5% of the words). `/stock`:
/// changes in run 3 (66.7%). `/a`: never changes.
fn route() -> Route {
    let visit = Arc::new(AtomicUsize::new(0));
    Arc::new(move |r: &Req| {
        let page = |body: &str| html(&format!("<html><body>{body}</body></html>"));
        let n = visit.load(Ordering::SeqCst);
        match r.path.as_str() {
            "/" => {
                visit.fetch_add(1, Ordering::SeqCst);
                page("<a href=/a>a</a> <a href=/news>news</a> <a href=/stock>stock</a>")
            }
            "/a" => page("<p>A page that never changes.</p>"),
            "/news" => page(&format!(
                "<p>Updated today</p><article>Firmware 2.1 is out.</article>\
                 <div class=\"ad\">Offer number {n}</div>"
            )),
            "/stock" => page(if n >= 3 {
                "<h1>Router</h1><div id=\"stock\">In stock</div>"
            } else {
                "<h1>Router</h1><div id=\"stock\">Sold out</div>"
            }),
            _ => Resp::Full {
                status: 404,
                headers: vec![],
                body: vec![],
            },
        }
    })
}

struct World {
    s: Setup,
    site: Site,
    hook: sinks::Web,
    _feed_dir: tempfile::TempDir,
    feed: std::path::PathBuf,
    cfg: FetchConfig,
    crawler: Crawler,
}

fn rules_text(
    port: u16,
    alert_at: &str,
    hook: std::net::SocketAddr,
    feed: &std::path::Path,
    extra: &str,
) -> String {
    format!(
        r#"
console_url = "https://fv.lan/"

[[rule]]
name = "site"
include = ["https://localhost:{port}/**"]
[rule.crawl]
start = ["https://localhost:{port}/"]
depth = 1
rate = "100/s"
private_network = true
[rule.compare]
alert_at = "{alert_at}"

[[rule]]
name = "other"
include = ["https://other.example/**"]

[[alert]]
name = "console"
[alert.console]

[[alert]]
name = "hook"
[alert.webhook]
url = "http://{hook}/hook"

[[alert]]
name = "feed"
[alert.rss]
file = '{feed}'
items = 2

[[alert]]
name = "other only"
rules = ["other"]
[alert.console]

[[alert]]
name = "site only"
rules = ["site"]
[alert.console]
{extra}
"#,
        feed = feed.display()
    )
}

async fn world(alert_at: &str) -> World {
    let public = ca("public");
    let site = site(public.clone(), route()).await;
    let hook = sinks::web(None, 200).await;
    let feed_dir = tempfile::tempdir().unwrap();
    let feed = feed_dir.path().join("changes.xml");
    let rules = rule_set(&rules_text(site.port, alert_at, hook.addr, &feed, ""));
    let r = rules.clone();
    let s = setup(&public, move |c| c.rules = r).await;
    let cfg = FetchConfig::new(
        s.proxy.addr(),
        s.interception.cert().der().clone(),
        s.proxy.crawler_token(),
    );
    let crawler = Crawler::open(s._dir.path().join("crawl.db"), cfg.clone(), rules).unwrap();
    World {
        s,
        site,
        hook,
        _feed_dir: feed_dir,
        feed,
        cfg,
        crawler,
    }
}

impl World {
    async fn run(&self) -> Report {
        let job = self.crawler.start("site").unwrap();
        let (tx, rx) = watch::channel(false);
        let r = self.crawler.run(job, rx).await.unwrap();
        drop(tx);
        self.s.proxy.flush(Duration::from_secs(5)).await;
        r
    }

    /// The paths of the pages posted to the webhook, in order.
    fn posted(&self) -> Vec<String> {
        self.hook
            .got
            .lock()
            .unwrap()
            .iter()
            .map(|p| {
                let j: serde_json::Value = serde_json::from_slice(&p.body).unwrap();
                self.path(j["url"].as_str().unwrap())
            })
            .collect()
    }

    fn path(&self, url: &str) -> String {
        url.replace(&format!("https://localhost:{}", self.site.port), "")
    }

    /// The guids in the feed, in order.
    fn feed_items(&self) -> Vec<String> {
        let f = std::fs::read_to_string(&self.feed).unwrap_or_default();
        f.split("<guid isPermaLink=\"false\">")
            .skip(1)
            .map(|s| s.split('<').next().unwrap().to_owned())
            .collect()
    }

    fn set_status(&self, s: u16) {
        *self.hook.status.lock().unwrap() = s;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_go_to_their_sinks_once() {
    let w = world("5%").await;
    // Run 1: every page is new; nothing to report.
    let r = w.run().await;
    assert_eq!((r.alerts_sent, r.alerts_failed), (0, 0));
    assert!(w.posted().is_empty());
    assert!(!w.feed.exists(), "no feed before the first alert");

    // Run 2: /news changed. Console, "site only", webhook and feed get it;
    // "other only" listens to another rule.
    let r = w.run().await;
    assert_eq!(
        (r.significant, r.alerts_sent, r.alerts_failed),
        (1, 4, 0),
        "{r:?}"
    );
    assert_eq!(w.posted(), ["/news"]);
    let n = w.crawler.notices(10).unwrap();
    assert_eq!(n.len(), 1);
    assert_eq!(w.path(&n[0].url), "/news");
    let first = n[0].id;
    assert_eq!(n[0].link, Some(format!("https://fv.lan/changes/{first}")));
    assert!(n[0].diff.contains("- 1\n+ 2"), "{}", n[0].diff);
    assert_eq!(w.feed_items(), [format!("ferovault-change-{first}")]);
    assert!(w.crawler.alert_log("other only").unwrap().is_empty());
    assert_eq!(w.crawler.alert_log("site only").unwrap().len(), 1);

    // Run 3: /news and /stock changed, and the webhook is down.
    w.set_status(503);
    let r = w.run().await;
    assert_eq!(
        (r.significant, r.alerts_sent, r.alerts_failed),
        (2, 6, 2),
        "{r:?}"
    );
    assert_eq!(w.posted().len(), 3, "both were tried");
    let log = w.crawler.alert_log("hook").unwrap();
    assert_eq!(log.len(), 3);
    assert!(
        log[1..]
            .iter()
            .all(|l| l.attempts == 1 && l.sent_ms.is_none())
    );
    assert_eq!(
        log[1].error.as_deref(),
        Some("webhook: answered 503 Service Unavailable")
    );
    // The feed keeps the latest two, newest first.
    let items = w.feed_items();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items,
        [
            format!("ferovault-change-{}", log[2].change),
            format!("ferovault-change-{}", log[1].change)
        ]
    );

    // The webhook is back: the two failed ones go out, nothing else.
    w.set_status(200);
    let a = w.crawler.send_alerts().await.unwrap();
    assert_eq!((a.sent, a.failed, a.given_up), (2, 0, 0), "{a:?}");
    let mut retried = w.posted()[3..].to_vec();
    retried.sort();
    assert_eq!(retried, ["/news", "/stock"]);
    // And nothing twice.
    let a = w.crawler.send_alerts().await.unwrap();
    assert_eq!((a.sent, a.failed, a.given_up), (0, 0, 0));
    assert_eq!(w.posted().len(), 5);
    assert_eq!(w.crawler.notices(10).unwrap().len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_sink_is_given_up_and_a_new_sink_starts_fresh() {
    let w = world("5%").await;
    w.run().await;
    w.set_status(500);
    let r = w.run().await;
    assert_eq!(r.alerts_failed, 1);
    for _ in 2..MAX_ALERT_TRIES {
        let a = w.crawler.send_alerts().await.unwrap();
        assert_eq!((a.sent, a.failed, a.given_up), (0, 1, 0));
    }
    let a = w.crawler.send_alerts().await.unwrap();
    assert_eq!((a.sent, a.failed, a.given_up), (0, 0, 1), "the last try");
    assert_eq!(w.posted().len(), MAX_ALERT_TRIES as usize);
    // Not tried again, even once the webhook is back.
    w.set_status(200);
    let a = w.crawler.send_alerts().await.unwrap();
    assert_eq!(a, Default::default());
    assert_eq!(w.posted().len(), MAX_ALERT_TRIES as usize);

    // A sink added now does not get the earlier change.
    let extra = "[[alert]]\nname = \"late\"\n[alert.console]\n";
    let text = rules_text(w.site.port, "5%", w.hook.addr, &w.feed, extra);
    drop(w.crawler);
    let c = Crawler::open(
        w.s._dir.path().join("crawl.db"),
        w.cfg.clone(),
        rule_set(&text),
    )
    .unwrap();
    assert_eq!(c.send_alerts().await.unwrap(), Default::default());
    assert!(c.alert_log("late").unwrap().is_empty());
}

/// Control: with `alert_at` above every change, changes are recorded but
/// nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn control_below_the_threshold_nothing_is_sent() {
    let w = world("90%").await;
    w.run().await;
    w.run().await;
    let r = w.run().await;
    assert_eq!((r.changed, r.significant), (2, 0), "{r:?}");
    assert_eq!((r.alerts_sent, r.alerts_failed), (0, 0));
    assert!(w.posted().is_empty());
    assert!(w.crawler.notices(10).unwrap().is_empty());
    assert!(!w.feed.exists());
}
