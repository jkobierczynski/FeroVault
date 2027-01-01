// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2d: the scheduler. "Done when": jobs run on time across restarts.

#[path = "../../proxy/tests/common/mod.rs"]
mod common;
use common::*;

use ferovault_crawler::scheduler::{
    BoxFuture, Clock, CrawlRunner, Outcome, Plan, Runner, Scheduler, SystemClock, plans,
};
use ferovault_crawler::{Crawler, FetchConfig};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use tokio::sync::watch;

fn t(s: &str) -> Timestamp {
    s.parse().unwrap()
}

/// Virtual time: sleeping jumps to the wake time at once. Past `until` it
/// stops the scheduler instead.
struct TestClock {
    now: Mutex<Timestamp>,
    until: Timestamp,
    stop: watch::Sender<bool>,
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.now.lock().unwrap()
    }

    fn sleep_until<'a>(&'a self, at: Timestamp, _stop: watch::Receiver<bool>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if at > self.until {
                let _ = self.stop.send(true);
            } else {
                let mut n = self.now.lock().unwrap();
                *n = (*n).max(at);
            }
            tokio::task::yield_now().await;
        })
    }
}

impl TestClock {
    fn advance(&self, d: Duration) {
        let mut n = self.now.lock().unwrap();
        *n = n
            .checked_add(jiff::SignedDuration::try_from(d).unwrap())
            .unwrap();
    }
}

/// Records when each run started; each run takes `takes` of virtual time
/// and reports the next value of `changed`.
struct FakeRunner {
    clock: Arc<TestClock>,
    takes: Duration,
    changed: Mutex<std::collections::VecDeque<Option<bool>>>,
    starts: Mutex<Vec<Timestamp>>,
    /// Block the first run until stopped (a run cut off by shutdown).
    hang_first: bool,
}

impl Runner for FakeRunner {
    fn run<'a>(&'a self, _key: &'a str, mut stop: watch::Receiver<bool>) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let first = {
                let mut s = self.starts.lock().unwrap();
                s.push(self.clock.now());
                s.len() == 1
            };
            if first && self.hang_first {
                while !*stop.borrow() {
                    let _ = stop.changed().await;
                }
                return Outcome::default();
            }
            self.clock.advance(self.takes);
            Outcome {
                finished: true,
                changed: self.changed.lock().unwrap().pop_front().flatten(),
                note: String::new(),
            }
        })
    }
}

struct Session {
    runner: Arc<FakeRunner>,
    sched: Scheduler,
    stop: watch::Receiver<bool>,
}

fn session(db: &std::path::Path, plans: Vec<Plan>, now: &str, until: &str) -> Session {
    let (tx, rx) = watch::channel(false);
    let clock = Arc::new(TestClock {
        now: Mutex::new(t(now)),
        until: t(until),
        stop: tx,
    });
    let runner = Arc::new(FakeRunner {
        clock: clock.clone(),
        takes: Duration::from_secs(300),
        changed: Default::default(),
        starts: Default::default(),
        hang_first: false,
    });
    let sched = Scheduler::open(db, plans, TimeZone::UTC, clock.clone(), runner.clone()).unwrap();
    Session {
        runner,
        sched,
        stop: rx,
    }
}

impl Session {
    async fn run(&self) -> Vec<String> {
        tokio::time::timeout(Duration::from_secs(10), self.sched.run(self.stop.clone()))
            .await
            .expect("scheduler stops")
            .unwrap();
        self.runner
            .starts
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.to_string())
            .collect()
    }
}

fn rules_plans(toml: &str) -> Vec<Plan> {
    plans(&RuleSet::parse(toml).unwrap()).unwrap()
}

fn nightly(spec: &str) -> Vec<Plan> {
    rules_plans(&format!(
        "[[rule]]\nname = \"n\"\ninclude = [\"https://a.example/**\"]\n[rule.crawl]\nschedule = \"{spec}\"\n"
    ))
}

#[tokio::test]
async fn cron_runs_on_time_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    let s = session(
        &db,
        nightly("0 3 * * *"),
        "2026-01-01T00:00:00Z",
        "2026-01-02T12:00:00Z",
    );
    assert_eq!(
        s.run().await,
        vec!["2026-01-01T03:00:00Z", "2026-01-02T03:00:00Z"]
    );
    drop(s);
    // Down from 2 January 12:00 to 4 January 10:00: the run of 3 January
    // was missed (and the one of 4 January fell in the downtime too). It is
    // skipped, not caught up: the next run is on time, on the 5th.
    let s = session(
        &db,
        nightly("0 3 * * *"),
        "2026-01-04T10:00:00Z",
        "2026-01-06T12:00:00Z",
    );
    assert_eq!(
        s.run().await,
        vec!["2026-01-05T03:00:00Z", "2026-01-06T03:00:00Z"]
    );
    let h = s.sched.history().unwrap();
    assert_eq!(h.len(), 5);
    assert_eq!(h[2].due.to_string(), "2026-01-03T03:00:00Z");
    assert!(h[2].skipped, "the missed run is in the history as skipped");
    assert_eq!(h.iter().filter(|r| r.skipped).count(), 1);
    assert!(h.iter().all(|r| r.ended.is_some()));
}

/// A restart within the grace time still runs the missed run; the control
/// just past it skips it.
#[tokio::test]
async fn a_restart_at_the_scheduled_minute_still_runs() {
    let mut got = Vec::new();
    for restart in ["2026-01-02T03:04:00Z", "2026-01-02T03:06:00Z"] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("s.db");
        let s = session(
            &db,
            nightly("0 3 * * *"),
            "2026-01-01T12:00:00Z",
            "2026-01-01T13:00:00Z",
        );
        assert!(s.run().await.is_empty());
        drop(s);
        let s = session(&db, nightly("0 3 * * *"), restart, "2026-01-02T12:00:00Z");
        got.push(s.run().await);
    }
    assert_eq!(
        got[0],
        vec!["2026-01-02T03:04:00Z"],
        "within the grace time"
    );
    assert!(got[1].is_empty(), "past the grace time: {:?}", got[1]);
}

#[tokio::test]
async fn an_interrupted_run_runs_again_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    let (tx, rx) = watch::channel(false);
    let clock = Arc::new(TestClock {
        now: Mutex::new(t("2026-01-01T02:59:00Z")),
        until: t("2026-01-09T00:00:00Z"),
        stop: tx.clone(),
    });
    let runner = Arc::new(FakeRunner {
        clock: clock.clone(),
        takes: Duration::ZERO,
        changed: Default::default(),
        starts: Default::default(),
        hang_first: true,
    });
    let sched = Scheduler::open(
        &db,
        nightly("0 3 * * *"),
        TimeZone::UTC,
        clock.clone(),
        runner.clone(),
    )
    .unwrap();
    let task = async {
        // Shut down while the 03:00 run is going.
        while runner.starts.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
        tx.send(true).unwrap();
    };
    let (r, ()) = tokio::join!(sched.run(rx), task);
    r.unwrap();
    assert_eq!(sched.history().unwrap()[0].ended, None);
    drop(sched);
    // Back at 05:00 the same day: it runs at once, not the next night.
    let s = session(
        &db,
        nightly("0 3 * * *"),
        "2026-01-01T05:00:00Z",
        "2026-01-02T12:00:00Z",
    );
    assert_eq!(
        s.run().await,
        vec!["2026-01-01T05:00:00Z", "2026-01-02T03:00:00Z"]
    );
}

#[tokio::test]
async fn a_long_run_does_not_pile_up() {
    let dir2 = tempfile::tempdir().unwrap();
    let (tx, rx) = watch::channel(false);
    let clock = Arc::new(TestClock {
        now: Mutex::new(t("2026-01-01T00:00:00Z")),
        until: t("2026-01-01T02:00:00Z"),
        stop: tx,
    });
    let runner = Arc::new(FakeRunner {
        clock: clock.clone(),
        takes: Duration::from_secs(35 * 60),
        changed: Default::default(),
        starts: Default::default(),
        hang_first: false,
    });
    let sched = Scheduler::open(
        dir2.path().join("s.db"),
        nightly("*/10 * * * *"),
        TimeZone::UTC,
        clock.clone(),
        runner.clone(),
    )
    .unwrap();
    sched.run(rx).await.unwrap();
    let starts: Vec<String> = runner
        .starts
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.to_string())
        .collect();
    // 00:10 ends 00:45, so 00:50; ends 01:25, so 01:30 (times during a run
    // are skipped, not queued).
    assert_eq!(
        starts,
        vec![
            "2026-01-01T00:10:00Z",
            "2026-01-01T00:50:00Z",
            "2026-01-01T01:30:00Z"
        ]
    );
}

#[tokio::test]
async fn adaptive_interval_follows_changes_and_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    let p = rules_plans(
        "[[rule]]\nname = \"w\"\ninclude = [\"https://a.example/**\"]\n[rule.crawl]\n\
         schedule = \"adaptive\"\ninterval_min = \"1h\"\ninterval_max = \"8h\"\n",
    );
    let s = session(
        &db,
        p.clone(),
        "2026-01-01T00:00:00Z",
        "2026-01-01T04:00:00Z",
    );
    s.runner
        .changed
        .lock()
        .unwrap()
        .extend([Some(true), Some(false), Some(false)]);
    // Runs take 5 minutes; the interval counts from the end. A new plan
    // runs at once: 00:00 (changed: 1h), 01:05 (same: 2h), 03:10 (same: 4h).
    assert_eq!(
        s.run().await,
        vec![
            "2026-01-01T00:00:00Z",
            "2026-01-01T01:05:00Z",
            "2026-01-01T03:10:00Z"
        ]
    );
    let st = s.sched.states().unwrap();
    assert_eq!(st[0].interval, Some(Duration::from_secs(4 * 3600)));
    assert_eq!(st[0].next.to_string(), "2026-01-01T07:15:00Z");
    drop(s);
    // Restarted at 05:00: it still runs at 07:15 with the 4h interval, then
    // 8h (the cap) and, after a change, 4h.
    let s = session(
        &db,
        p.clone(),
        "2026-01-01T05:00:00Z",
        "2026-01-02T05:00:00Z",
    );
    s.runner
        .changed
        .lock()
        .unwrap()
        .extend([Some(false), Some(false), Some(true)]);
    assert_eq!(
        s.run().await,
        vec![
            "2026-01-01T07:15:00Z",
            "2026-01-01T15:20:00Z",
            "2026-01-01T23:25:00Z",
            "2026-01-02T03:30:00Z"
        ]
    );
    drop(s);
    // Down from 05:00 until 12:00 on the 2nd: the run due at 07:35 is
    // skipped, and the next comes one interval (4h) after the restart.
    let s = session(&db, p, "2026-01-02T12:00:00Z", "2026-01-02T18:00:00Z");
    assert_eq!(s.run().await, vec!["2026-01-02T16:00:00Z"]);
    let h = s.sched.history().unwrap();
    assert!(h[h.len() - 2].skipped && !h[h.len() - 1].skipped);
}

#[tokio::test]
async fn a_changed_schedule_starts_afresh_and_removed_plans_go() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("s.db");
    let s = session(
        &db,
        nightly("0 3 * * *"),
        "2026-01-01T00:00:00Z",
        "2026-01-01T01:00:00Z",
    );
    s.run().await;
    assert_eq!(
        s.sched.states().unwrap()[0].next.to_string(),
        "2026-01-01T03:00:00Z"
    );
    drop(s);
    let s = session(
        &db,
        nightly("0 4 * * *"),
        "2026-01-01T00:30:00Z",
        "2026-01-01T01:00:00Z",
    );
    assert_eq!(
        s.sched.states().unwrap()[0].next.to_string(),
        "2026-01-01T04:00:00Z"
    );
    drop(s);
    let s = session(&db, vec![], "2026-01-01T00:30:00Z", "2026-01-01T01:00:00Z");
    assert!(s.sched.states().unwrap().is_empty());
}

// ------------------------------------------------ with the real crawler

/// The page's text: the same every time, or new every time.
fn site_route(changing: bool) -> Route {
    let n = Arc::new(AtomicUsize::new(0));
    Arc::new(move |r: &Req| match r.path.as_str() {
        "/robots.txt" => Resp::Full {
            status: 404,
            headers: vec![],
            body: vec![],
        },
        _ => {
            let v = if changing {
                n.fetch_add(1, Ordering::SeqCst)
            } else {
                0
            };
            html(&format!("<html><body><p>version {v}</p></body></html>"))
        }
    })
}

/// Stops the scheduler after `runs` runs.
struct Counting {
    inner: CrawlRunner,
    left: AtomicUsize,
    stop: watch::Sender<bool>,
}

impl Runner for Counting {
    fn run<'a>(&'a self, key: &'a str, stop: watch::Receiver<bool>) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let o = self.inner.run(key, stop).await;
            if self.left.fetch_sub(1, Ordering::SeqCst) == 1 {
                let _ = self.stop.send(true);
            }
            o
        })
    }
}

/// Gaps between run starts, in seconds, for a real crawl on the adaptive
/// schedule 1s to 4s.
async fn real_gaps(changing: bool) -> Vec<f64> {
    let public = ca("public");
    let site = site(public.clone(), site_route(changing)).await;
    let rules = rule_set(&format!(
        r#"
[[rule]]
name = "watch"
include = ["https://localhost:{p}/**"]
[rule.crawl]
start = ["https://localhost:{p}/"]
depth = 0
rate = "50/s"
private_network = true
schedule = "adaptive"
interval_min = "1s"
interval_max = "4s"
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
    let db = s._dir.path().join("crawl.db");
    let crawler = Arc::new(Crawler::open(&db, cfg, rules.clone()).unwrap());
    let (tx, rx) = watch::channel(false);
    let runner = Arc::new(Counting {
        inner: CrawlRunner(crawler),
        left: AtomicUsize::new(4),
        stop: tx,
    });
    let sched = Scheduler::open(
        s._dir.path().join("schedule.db"),
        plans(&rules).unwrap(),
        TimeZone::UTC,
        Arc::new(SystemClock),
        runner,
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(60), sched.run(rx))
        .await
        .unwrap()
        .unwrap();
    let h = sched.history().unwrap();
    assert_eq!(h.len(), 4);
    let changed: Vec<Option<bool>> = h.iter().map(|r| r.changed).collect();
    let want = if changing {
        vec![Some(true); 4]
    } else {
        vec![Some(true), Some(false), Some(false), Some(false)]
    };
    assert_eq!(changed, want);
    // Each gap is measured from the previous run's end.
    h.windows(2)
        .map(|w| {
            (w[1].started.as_millisecond() - w[0].ended.unwrap().as_millisecond()) as f64 / 1000.0
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn real_crawls_back_off_when_nothing_changes() {
    let gaps = real_gaps(false).await;
    println!("unchanged page: gaps {gaps:?}");
    // First run: new page (1s). Then unchanged: 2s, 4s.
    for (g, want) in gaps.iter().zip([1.0, 2.0, 4.0]) {
        assert!(*g >= want - 0.01 && *g < want + 1.0, "{gaps:?}");
    }
}

/// Control: a page that changes every time keeps the shortest interval.
#[tokio::test(flavor = "multi_thread")]
async fn control_real_crawls_of_a_changing_page_stay_at_the_minimum() {
    let gaps = real_gaps(true).await;
    println!("changing page: gaps {gaps:?}");
    for g in &gaps {
        assert!(*g >= 0.99 && *g < 2.0, "{gaps:?}");
    }
}
