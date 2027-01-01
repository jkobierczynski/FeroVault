// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The scheduler: runs each scheduled rule on time, across restarts.
//!
//! - A rule with `[rule.crawl] schedule` is a plan. A cron schedule runs at
//!   its times in the server's time zone. An adaptive schedule runs again
//!   after an interval that halves when a run found changes and doubles
//!   when it found none, between `interval_min` and `interval_max`.
//! - When each plan runs next is kept in SQLite. After a restart a plan
//!   whose time passed while the server was down, more than [`GRACE`] ago,
//!   skips that run and waits for its next time; the skipped run is in the
//!   history. A run that was still going when the server stopped runs
//!   again at once; the crawl job resumes where it was.
//! - Runs happen one at a time. A run that takes longer than the schedule's
//!   period does not pile up: the next time is counted from its end.
//! - Changing a plan's schedule in the rules starts it afresh.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferovault_rules::{RuleSet, schema};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::watch;

use crate::cron::Cron;

/// A run missed by at most this much while the server was down still
/// runs at start (a restart at the scheduled minute); longer ago, it is
/// skipped.
pub const GRACE: Duration = Duration::from_secs(300);

/// A boxed future, for the traits below.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// When a plan runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum When {
    /// At the times of a cron schedule.
    Cron(Cron),
    /// After an interval that adapts to how often the target changes.
    Adaptive {
        /// Shortest interval.
        min: Duration,
        /// Longest interval.
        max: Duration,
    },
}

/// Something to run on a schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// `rule:<name>`.
    pub key: String,
    /// When.
    pub when: When,
    /// The schedule as written, to notice changes.
    pub spec: String,
}

/// The plans in a rule set: every enabled rule with a schedule.
pub fn plans(rules: &RuleSet) -> std::result::Result<Vec<Plan>, String> {
    let mut out = Vec::new();
    for (_, r) in rules.rules() {
        let Some(c) = r.crawl.as_ref().filter(|_| r.enabled) else {
            continue;
        };
        let Some(s) = &c.schedule else {
            continue;
        };
        let (when, spec) = if s.is_adaptive() {
            let min = c.interval_min.map_or(schema::DEFAULT_INTERVAL_MIN, |v| v.0);
            let max = c.interval_max.map_or(schema::DEFAULT_INTERVAL_MAX, |v| v.0);
            (
                When::Adaptive { min, max },
                format!("adaptive {}s-{}s", min.as_secs(), max.as_secs()),
            )
        } else {
            (
                When::Cron(Cron::parse(&s.0).map_err(|e| format!("rule {:?}: {e}", r.name))?),
                s.0.clone(),
            )
        };
        out.push(Plan {
            key: format!("rule:{}", r.name),
            when,
            spec,
        });
    }
    Ok(out)
}

/// The next adaptive interval: half after a change, double after none,
/// the same when it is not known; within `min` and `max`.
pub fn adapt(current: Duration, changed: Option<bool>, min: Duration, max: Duration) -> Duration {
    let next = match changed {
        Some(true) => current / 2,
        Some(false) => current.saturating_mul(2),
        None => current,
    };
    next.clamp(min, max)
}

/// What a run gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// It ran to the end (it was not stopped).
    pub finished: bool,
    /// Whether it found changes, if it can tell.
    pub changed: Option<bool>,
    /// A short note for the job list.
    pub note: String,
}

/// Runs a plan.
pub trait Runner: Send + Sync {
    /// Run the plan `key` until done or `stop` turns true.
    fn run<'a>(&'a self, key: &'a str, stop: watch::Receiver<bool>) -> BoxFuture<'a, Outcome>;
}

/// Wall-clock time, replaceable in tests.
pub trait Clock: Send + Sync {
    /// Now.
    fn now(&self) -> Timestamp;
    /// Wait until `at` (or return early if `stop` turns true).
    fn sleep_until<'a>(&'a self, at: Timestamp, stop: watch::Receiver<bool>) -> BoxFuture<'a, ()>;
}

/// The system clock. It sleeps in steps of at most a minute, so a clock
/// change or a suspended machine does not make it miss a run by long.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }

    fn sleep_until<'a>(
        &'a self,
        at: Timestamp,
        mut stop: watch::Receiver<bool>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            loop {
                let left = at.as_millisecond() - Timestamp::now().as_millisecond();
                if left <= 0 || *stop.borrow() {
                    return;
                }
                let step = Duration::from_millis(left.min(60_000) as u64);
                tokio::select! {
                    _ = tokio::time::sleep(step) => {}
                    _ = stop.changed() => return,
                }
            }
        })
    }
}

/// A run in the history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    /// The plan.
    pub key: String,
    /// When it was due.
    pub due: Timestamp,
    /// When it started.
    pub started: Timestamp,
    /// When it ended (None: it was interrupted).
    pub ended: Option<Timestamp>,
    /// Whether it found changes.
    pub changed: Option<bool>,
    /// It did not run: it was due while the server was down.
    pub skipped: bool,
}

/// A plan's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// The plan.
    pub key: String,
    /// When it runs next.
    pub next: Timestamp,
    /// The current interval of an adaptive plan.
    pub interval: Option<Duration>,
}

/// Scheduler errors are SQLite errors.
pub type Result<T> = std::result::Result<T, rusqlite::Error>;

/// The scheduler.
pub struct Scheduler {
    db: Mutex<Connection>,
    plans: Vec<Plan>,
    tz: TimeZone,
    clock: Arc<dyn Clock>,
    runner: Arc<dyn Runner>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler")
            .field("plans", &self.plans)
            .finish_non_exhaustive()
    }
}

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS schedule (
    key TEXT PRIMARY KEY,
    spec TEXT NOT NULL,
    next_ms INTEGER NOT NULL,
    interval_ms INTEGER,
    running INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS schedule_run (
    id INTEGER PRIMARY KEY,
    key TEXT NOT NULL,
    due_ms INTEGER NOT NULL,
    start_ms INTEGER NOT NULL,
    end_ms INTEGER,
    changed INTEGER,
    note TEXT
);
";

fn ts(ms: i64) -> Timestamp {
    Timestamp::from_millisecond(ms).unwrap_or(Timestamp::UNIX_EPOCH)
}

impl Scheduler {
    /// Open the schedule at `db` for these plans. Plans new or changed
    /// since the last start are set up; plans gone are removed.
    pub fn open(
        db: impl AsRef<Path>,
        plans: Vec<Plan>,
        tz: TimeZone,
        clock: Arc<dyn Clock>,
        runner: Arc<dyn Runner>,
    ) -> Result<Self> {
        let conn = Connection::open(db)?;
        conn.execute_batch(SCHEMA)?;
        let now = clock.now();
        {
            let keys: Vec<&str> = plans.iter().map(|p| p.key.as_str()).collect();
            let mut st = conn.prepare("SELECT key FROM schedule")?;
            let old: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<Result<_>>()?;
            for k in old.iter().filter(|k| !keys.contains(&k.as_str())) {
                conn.execute("DELETE FROM schedule WHERE key = ?1", [k])?;
            }
        }
        for p in &plans {
            let known: Option<(String, i64, Option<i64>, bool)> = conn
                .query_row(
                    "SELECT spec, next_ms, interval_ms, running FROM schedule WHERE key = ?1",
                    [&p.key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            if let Some((spec, next_ms, interval_ms, running)) = known
                && spec == p.spec
            {
                let grace = GRACE.as_millis() as i64;
                if running {
                    // Interrupted last time: run again now.
                    conn.execute(
                        "UPDATE schedule SET next_ms = min(next_ms, ?2), running = 0 WHERE key = ?1",
                        params![p.key, now.as_millisecond()],
                    )?;
                } else if next_ms + grace < now.as_millisecond() {
                    // Missed while the server was down: skip to the next time.
                    let next = match &p.when {
                        When::Cron(c) => c.next_after(now, &tz).unwrap_or(Timestamp::MAX),
                        When::Adaptive { min, .. } => {
                            let i = interval_ms.map_or(*min, |ms| Duration::from_millis(ms as u64));
                            now.checked_add(
                                jiff::SignedDuration::try_from(i)
                                    .unwrap_or(jiff::SignedDuration::MAX),
                            )
                            .unwrap_or(Timestamp::MAX)
                        }
                    };
                    tracing::info!(plan = %p.key, due = %ts(next_ms), next = %next, "run missed while down: skipped");
                    conn.execute(
                        "INSERT INTO schedule_run (key, due_ms, start_ms, end_ms, note)
                         VALUES (?1, ?2, ?3, ?3, 'skipped')",
                        params![p.key, next_ms, now.as_millisecond()],
                    )?;
                    conn.execute(
                        "UPDATE schedule SET next_ms = ?2 WHERE key = ?1",
                        params![p.key, next.as_millisecond()],
                    )?;
                }
                continue;
            }
            let (next, interval) = match &p.when {
                When::Cron(c) => (c.next_after(now, &tz).unwrap_or(Timestamp::MAX), None),
                // A new adaptive plan runs now, starting at the shortest
                // interval.
                When::Adaptive { min, .. } => (now, Some(*min)),
            };
            conn.execute(
                "INSERT INTO schedule (key, spec, next_ms, interval_ms) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (key) DO UPDATE SET spec = ?2, next_ms = ?3, interval_ms = ?4, running = 0",
                params![
                    p.key,
                    p.spec,
                    next.as_millisecond(),
                    interval.map(|d| d.as_millis() as i64)
                ],
            )?;
        }
        Ok(Self {
            db: Mutex::new(conn),
            plans,
            tz,
            clock,
            runner,
        })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every plan's state, soonest first.
    pub fn states(&self) -> Result<Vec<State>> {
        let db = self.db();
        let mut st =
            db.prepare("SELECT key, next_ms, interval_ms FROM schedule ORDER BY next_ms, key")?;
        st.query_map([], |r| {
            Ok(State {
                key: r.get(0)?,
                next: ts(r.get(1)?),
                interval: r
                    .get::<_, Option<i64>>(2)?
                    .map(|ms| Duration::from_millis(ms as u64)),
            })
        })?
        .collect()
    }

    /// The runs so far, oldest first.
    pub fn history(&self) -> Result<Vec<Run>> {
        let db = self.db();
        let mut st = db.prepare(
            "SELECT key, due_ms, start_ms, end_ms, changed, note IS 'skipped'
             FROM schedule_run ORDER BY id",
        )?;
        st.query_map([], |r| {
            Ok(Run {
                key: r.get(0)?,
                due: ts(r.get(1)?),
                started: ts(r.get(2)?),
                ended: r.get::<_, Option<i64>>(3)?.map(ts),
                changed: r.get::<_, Option<bool>>(4)?,
                skipped: r.get(5)?,
            })
        })?
        .collect()
    }

    /// Run plans as they come due, until `stop` turns true.
    pub async fn run(&self, mut stop: watch::Receiver<bool>) -> Result<()> {
        loop {
            if *stop.borrow() {
                return Ok(());
            }
            let Some(s) = self.states()?.into_iter().next() else {
                // Nothing scheduled: wait to be stopped.
                let _ = stop.changed().await;
                continue;
            };
            let now = self.clock.now();
            if s.next > now {
                self.clock.sleep_until(s.next, stop.clone()).await;
                continue;
            }
            let Some(plan) = self.plans.iter().find(|p| p.key == s.key).cloned() else {
                continue;
            };
            self.run_one(&plan, &s, stop.clone()).await?;
        }
    }

    async fn run_one(&self, plan: &Plan, s: &State, stop: watch::Receiver<bool>) -> Result<()> {
        let start = self.clock.now();
        let run_id = {
            let db = self.db();
            db.execute(
                "UPDATE schedule SET running = 1 WHERE key = ?1",
                [&plan.key],
            )?;
            db.execute(
                "INSERT INTO schedule_run (key, due_ms, start_ms) VALUES (?1, ?2, ?3)",
                params![plan.key, s.next.as_millisecond(), start.as_millisecond()],
            )?;
            db.last_insert_rowid()
        };
        tracing::info!(plan = %plan.key, due = %s.next, "scheduled run");
        let out = self.runner.run(&plan.key, stop).await;
        if !out.finished {
            // Stopped: leave it marked running, so a restart runs it at once.
            return Ok(());
        }
        let end = self.clock.now();
        let (next, interval) = match &plan.when {
            // Times missed during a long run are skipped.
            When::Cron(c) => (
                c.next_after(end.max(s.next), &self.tz)
                    .unwrap_or(Timestamp::MAX),
                None,
            ),
            When::Adaptive { min, max } => {
                let i = adapt(s.interval.unwrap_or(*min), out.changed, *min, *max);
                let next = end
                    .checked_add(
                        jiff::SignedDuration::try_from(i).unwrap_or(jiff::SignedDuration::MAX),
                    )
                    .unwrap_or(Timestamp::MAX);
                (next, Some(i))
            }
        };
        let db = self.db();
        db.execute(
            "UPDATE schedule SET next_ms = ?2, interval_ms = ?3, running = 0 WHERE key = ?1",
            params![
                plan.key,
                next.as_millisecond(),
                interval.map(|d| d.as_millis() as i64)
            ],
        )?;
        db.execute(
            "UPDATE schedule_run SET end_ms = ?2, changed = ?3, note = ?4 WHERE id = ?1",
            params![run_id, end.as_millisecond(), out.changed, out.note],
        )?;
        Ok(())
    }
}

/// Runs `rule:<name>` plans with the crawler: it resumes the rule's
/// unfinished job if there is one, otherwise it starts a new one.
pub struct CrawlRunner(pub Arc<crate::Crawler>);

impl std::fmt::Debug for CrawlRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CrawlRunner")
    }
}

impl Runner for CrawlRunner {
    fn run<'a>(&'a self, key: &'a str, stop: watch::Receiver<bool>) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            let Some(rule) = key.strip_prefix("rule:") else {
                return Outcome {
                    finished: true,
                    changed: None,
                    note: format!("unknown plan {key:?}"),
                };
            };
            let job = match self.0.unfinished() {
                Ok(jobs) => jobs.into_iter().find(|(_, r)| r == rule).map(|(j, _)| j),
                Err(e) => {
                    return Outcome {
                        finished: true,
                        changed: None,
                        note: e.to_string(),
                    };
                }
            };
            let job = match job.map(Ok).unwrap_or_else(|| self.0.start(rule)) {
                Ok(j) => j,
                Err(e) => {
                    return Outcome {
                        finished: true,
                        changed: None,
                        note: e.to_string(),
                    };
                }
            };
            match self.0.run(job, stop).await {
                Ok(r) => Outcome {
                    finished: !r.stopped,
                    changed: match (r.changed, r.unchanged) {
                        (0, 0) => None,
                        (0, _) => Some(false),
                        _ => Some(true),
                    },
                    note: format!(
                        "{} pages ({} changed, {} unchanged), {} failed",
                        r.pages, r.changed, r.unchanged, r.failed
                    ),
                },
                Err(e) => Outcome {
                    finished: true,
                    changed: None,
                    note: e.to_string(),
                },
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_steps() {
        let (min, max) = (Duration::from_secs(60), Duration::from_secs(600));
        let mut i = min;
        let mut seen = Vec::new();
        for c in [
            Some(false),
            Some(false),
            Some(false),
            Some(false),
            None,
            Some(true),
            Some(true),
            Some(true),
            Some(true),
        ] {
            i = adapt(i, c, min, max);
            seen.push(i.as_secs());
        }
        assert_eq!(seen, vec![120, 240, 480, 600, 600, 300, 150, 75, 60]);
    }

    #[test]
    fn plans_from_rules() {
        let rules = RuleSet::parse(
            r#"
[[rule]]
name = "nightly"
include = ["https://a.example/**"]
[rule.crawl]
schedule = "0 3 * * *"

[[rule]]
name = "watch"
include = ["https://b.example/**"]
[rule.crawl]
schedule = "adaptive"
interval_min = "10m"

[[rule]]
name = "off"
enabled = false
include = ["https://c.example/**"]
[rule.crawl]
schedule = "@daily"

[[rule]]
name = "manual"
include = ["https://d.example/**"]
[rule.crawl]
depth = 1
"#,
        )
        .unwrap();
        let p = plans(&rules).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(
            (p[0].key.as_str(), p[0].spec.as_str()),
            ("rule:nightly", "0 3 * * *")
        );
        assert_eq!(
            p[1].when,
            When::Adaptive {
                min: Duration::from_secs(600),
                max: Duration::from_secs(7 * 86_400)
            }
        );
        assert_eq!(p[1].spec, "adaptive 600s-604800s");
    }
}
