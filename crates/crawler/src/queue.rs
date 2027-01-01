// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The crawl queue in SQLite, so a crawl resumes after a restart.
//!
//! Each job has items (pages and the files they need) and per-host state
//! (when the next request may go, how far backed off). An item being
//! fetched when the process stopped goes back to pending on open.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

/// A crawl job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JobId(pub i64);

/// Page or requisite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A page: counts toward `max_pages`, its links are followed.
    Page,
    /// A file a page needs.
    Requisite,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Page => "page",
            Kind::Requisite => "requisite",
        }
    }
}

/// An item to fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Row id.
    pub id: i64,
    /// The URL.
    pub url: String,
    /// Page or requisite.
    pub kind: Kind,
    /// `Sec-Fetch-Dest` to send.
    pub dest: String,
    /// Link depth (a requisite has its page's).
    pub depth: u32,
    /// The page that needs it, or linked to it.
    pub referer: Option<String>,
    /// Host and port, for politeness.
    pub host: String,
    /// Attempts so far.
    pub attempts: u32,
}

/// Counts for a job.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    /// Still to fetch.
    pub pending: u64,
    /// Fetched.
    pub done: u64,
    /// Pages fetched.
    pub pages_done: u64,
    /// Given up after retries or errors.
    pub failed: u64,
    /// Not fetched on purpose (robots.txt, private address).
    pub skipped: u64,
    /// Whether the job has finished.
    pub finished: bool,
}

/// What the last run saw of a page, for comparison.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageState {
    /// SHA-256 of the body (the rendered DOM for Chromium pages).
    pub hash: Vec<u8>,
    /// Its `ETag`.
    pub etag: Option<String>,
    /// Its `Last-Modified`.
    pub last_modified: Option<String>,
    /// Its readable text ([`ferovault_compare::Text`] as JSON).
    pub text: Option<String>,
    /// Its links, followed again when the server answers 304.
    pub links: Vec<String>,
    /// Its noise streaks ([`ferovault_compare::Noise`] as JSON).
    pub noise: Option<String>,
    /// Its structure, when the rule compares structure
    /// ([`ferovault_compare::structure::Structure`] as JSON).
    pub structure: Option<String>,
}

/// A change found by comparison.
#[derive(Clone, Debug, PartialEq)]
pub struct ChangeRecord {
    /// The page.
    pub url: String,
    /// When (ms since the epoch).
    pub at_ms: i64,
    /// Share of words changed (0 to 1; 1 for non-text files).
    pub ratio: f64,
    /// At or above the rule's `alert_at`.
    pub significant: bool,
    /// The text difference, as the comparison displays it.
    pub diff: String,
    /// Links, headings, forms, scripts and headers added and removed
    /// (step 4), when the rule compares structure.
    pub structure: Option<String>,
    /// The changed areas of the screenshot (step 5), when the rule takes
    /// screenshots.
    pub visual: Option<String>,
    /// The new screenshot with the changed areas highlighted (PNG).
    pub highlight: Option<Vec<u8>>,
}

/// A change with its id and rule, as stored.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredChange {
    /// Its id.
    pub id: i64,
    /// The rule that found it.
    pub rule: String,
    /// The change (without the highlight image).
    pub change: ChangeRecord,
}

/// Tries to send one change to one sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertLog {
    /// The change.
    pub change: i64,
    /// How often it was tried.
    pub attempts: u32,
    /// When it went out (ms), if it did.
    pub sent_ms: Option<i64>,
    /// The last error.
    pub error: Option<String>,
}

/// What comes next.
#[derive(Debug)]
pub enum Next {
    /// Fetch this now.
    Item(Item),
    /// Nothing is ready before this wall-clock time (ms).
    WaitUntil(i64),
    /// The queue is empty.
    Empty,
}

/// Queue errors are SQLite errors.
pub type Result<T> = std::result::Result<T, rusqlite::Error>;

/// The queue database.
#[derive(Debug)]
pub struct Queue {
    db: Mutex<Connection>,
}

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS job (
    id INTEGER PRIMARY KEY,
    rule TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    finished_ms INTEGER
);
CREATE TABLE IF NOT EXISTS item (
    id INTEGER PRIMARY KEY,
    job INTEGER NOT NULL REFERENCES job(id),
    key TEXT NOT NULL,
    url TEXT NOT NULL,
    kind TEXT NOT NULL,
    dest TEXT NOT NULL,
    depth INTEGER NOT NULL,
    referer TEXT,
    host TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    not_before_ms INTEGER NOT NULL DEFAULT 0,
    note TEXT,
    UNIQUE (job, key)
);
CREATE INDEX IF NOT EXISTS item_pending ON item (job, state, depth, kind, id);
CREATE TABLE IF NOT EXISTS page_state (
    rule TEXT NOT NULL,
    key TEXT NOT NULL,
    hash BLOB NOT NULL,
    etag TEXT,
    last_modified TEXT,
    text TEXT,
    links TEXT,
    noise TEXT,
    structure TEXT,
    PRIMARY KEY (rule, key)
);
CREATE TABLE IF NOT EXISTS page_shot (
    rule TEXT NOT NULL,
    key TEXT NOT NULL,
    png BLOB NOT NULL,
    PRIMARY KEY (rule, key)
);
CREATE TABLE IF NOT EXISTS change (
    id INTEGER PRIMARY KEY,
    job INTEGER NOT NULL,
    rule TEXT NOT NULL,
    url TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    ratio REAL NOT NULL,
    significant INTEGER NOT NULL,
    diff TEXT NOT NULL,
    structure TEXT,
    visual TEXT,
    highlight BLOB
);
CREATE TABLE IF NOT EXISTS suggestion (
    rule TEXT NOT NULL,
    url TEXT NOT NULL,
    region TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    PRIMARY KEY (rule, url, region)
);
CREATE TABLE IF NOT EXISTS alert_sink (
    name TEXT PRIMARY KEY,
    since INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_sent (
    change INTEGER NOT NULL,
    sink TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    sent_ms INTEGER,
    error TEXT,
    PRIMARY KEY (change, sink)
);
CREATE TABLE IF NOT EXISTS host (
    job INTEGER NOT NULL,
    host TEXT NOT NULL,
    not_before_ms INTEGER NOT NULL DEFAULT 0,
    backoff INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (job, host)
);
";

impl Queue {
    /// Open or create the queue. Items left in `fetching` go back to
    /// `pending`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(SCHEMA)?;
        // Columns added after the table first shipped (2f).
        for (table, col) in [
            ("page_state", "structure TEXT"),
            ("change", "structure TEXT"),
            ("change", "visual TEXT"),
            ("change", "highlight BLOB"),
        ] {
            let name = col.split(' ').next().expect("name");
            let has: bool = db.query_row(
                &format!("SELECT COUNT(*) > 0 FROM pragma_table_info('{table}') WHERE name = ?1"),
                [name],
                |r| r.get(0),
            )?;
            if !has {
                db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col}"))?;
            }
        }
        db.execute(
            "UPDATE item SET state = 'pending' WHERE state = 'fetching'",
            [],
        )?;
        Ok(Self { db: Mutex::new(db) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new job for a rule.
    pub fn new_job(&self, rule: &str, now_ms: i64) -> Result<JobId> {
        let db = self.db();
        db.execute(
            "INSERT INTO job (rule, created_ms) VALUES (?1, ?2)",
            params![rule, now_ms],
        )?;
        Ok(JobId(db.last_insert_rowid()))
    }

    /// The job's rule name.
    pub fn rule(&self, job: JobId) -> Result<Option<String>> {
        self.db()
            .query_row("SELECT rule FROM job WHERE id = ?1", [job.0], |r| r.get(0))
            .optional()
    }

    /// Jobs not finished, oldest first.
    pub fn unfinished(&self) -> Result<Vec<(JobId, String)>> {
        let db = self.db();
        let mut st =
            db.prepare("SELECT id, rule FROM job WHERE finished_ms IS NULL ORDER BY id")?;
        st.query_map([], |r| Ok((JobId(r.get(0)?), r.get(1)?)))?
            .collect()
    }

    /// Mark a job finished.
    pub fn finish(&self, job: JobId, now_ms: i64) -> Result<()> {
        self.db().execute(
            "UPDATE job SET finished_ms = ?2 WHERE id = ?1",
            params![job.0, now_ms],
        )?;
        Ok(())
    }

    /// Pages queued so far (in any state).
    pub fn pages(&self, job: JobId) -> Result<u64> {
        self.db().query_row(
            "SELECT count(*) FROM item WHERE job = ?1 AND kind = 'page'",
            [job.0],
            |r| r.get::<_, i64>(0).map(|n| n as u64),
        )
    }

    /// Add an item unless its key is already in the job. True if added.
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &self,
        job: JobId,
        key: &str,
        url: &str,
        kind: Kind,
        dest: &str,
        depth: u32,
        referer: Option<&str>,
        host: &str,
    ) -> Result<bool> {
        let n = self.db().execute(
            "INSERT OR IGNORE INTO item (job, key, url, kind, dest, depth, referer, host)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![job.0, key, url, kind.as_str(), dest, depth, referer, host],
        )?;
        Ok(n == 1)
    }

    /// The next item that may be fetched at `now_ms`: requisites of the
    /// current depth first, then pages, breadth first. It is marked
    /// `fetching`.
    pub fn next(&self, job: JobId, now_ms: i64) -> Result<Next> {
        let db = self.db();
        let item = db
            .query_row(
                "SELECT i.id, i.url, i.kind, i.dest, i.depth, i.referer, i.host, i.attempts
                 FROM item i LEFT JOIN host h ON h.job = i.job AND h.host = i.host
                 WHERE i.job = ?1 AND i.state = 'pending'
                   AND i.not_before_ms <= ?2 AND coalesce(h.not_before_ms, 0) <= ?2
                 ORDER BY i.depth, i.kind = 'page', i.id LIMIT 1",
                params![job.0, now_ms],
                |r| {
                    Ok(Item {
                        id: r.get(0)?,
                        url: r.get(1)?,
                        kind: if r.get::<_, String>(2)? == "page" {
                            Kind::Page
                        } else {
                            Kind::Requisite
                        },
                        dest: r.get(3)?,
                        depth: r.get(4)?,
                        referer: r.get(5)?,
                        host: r.get(6)?,
                        attempts: r.get(7)?,
                    })
                },
            )
            .optional()?;
        if let Some(it) = item {
            db.execute("UPDATE item SET state = 'fetching' WHERE id = ?1", [it.id])?;
            return Ok(Next::Item(it));
        }
        let wait: Option<i64> = db.query_row(
            "SELECT min(max(i.not_before_ms, coalesce(h.not_before_ms, 0)))
             FROM item i LEFT JOIN host h ON h.job = i.job AND h.host = i.host
             WHERE i.job = ?1 AND i.state = 'pending'",
            [job.0],
            |r| r.get(0),
        )?;
        Ok(match wait {
            Some(t) => Next::WaitUntil(t),
            None => Next::Empty,
        })
    }

    /// Set an item's outcome: `done`, `failed` or `skipped`.
    pub fn set(&self, id: i64, state: &str, note: Option<&str>) -> Result<()> {
        self.db().execute(
            "UPDATE item SET state = ?2, note = ?3 WHERE id = ?1",
            params![id, state, note],
        )?;
        Ok(())
    }

    /// Put an item back unchanged (it was not fetched).
    pub fn release(&self, id: i64) -> Result<()> {
        self.db()
            .execute("UPDATE item SET state = 'pending' WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Put an item back for a later try.
    pub fn retry(&self, id: i64, attempts: u32, not_before_ms: i64, note: &str) -> Result<()> {
        self.db().execute(
            "UPDATE item SET state = 'pending', attempts = ?2, not_before_ms = ?3, note = ?4
             WHERE id = ?1",
            params![id, attempts, not_before_ms, note],
        )?;
        Ok(())
    }

    /// A host's back-off level.
    pub fn backoff(&self, job: JobId, host: &str) -> Result<u32> {
        Ok(self
            .db()
            .query_row(
                "SELECT backoff FROM host WHERE job = ?1 AND host = ?2",
                params![job.0, host],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    /// No request to `host` before `not_before_ms`; set its back-off level.
    pub fn hold_host(
        &self,
        job: JobId,
        host: &str,
        not_before_ms: i64,
        backoff: u32,
    ) -> Result<()> {
        self.db().execute(
            "INSERT INTO host (job, host, not_before_ms, backoff) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (job, host) DO UPDATE SET not_before_ms = ?3, backoff = ?4",
            params![job.0, host, not_before_ms, backoff],
        )?;
        Ok(())
    }

    /// What the last run saw of a page.
    pub fn page_state(&self, rule: &str, key: &str) -> Result<Option<PageState>> {
        self.db()
            .query_row(
                "SELECT hash, etag, last_modified, text, links, noise, structure FROM page_state
                 WHERE rule = ?1 AND key = ?2",
                params![rule, key],
                |r| {
                    Ok(PageState {
                        hash: r.get(0)?,
                        etag: r.get(1)?,
                        last_modified: r.get(2)?,
                        text: r.get(3)?,
                        links: r
                            .get::<_, Option<String>>(4)?
                            .and_then(|j| serde_json::from_str(&j).ok())
                            .unwrap_or_default(),
                        noise: r.get(5)?,
                        structure: r.get(6)?,
                    })
                },
            )
            .optional()
    }

    /// Keep what this run saw of a page.
    pub fn set_page_state(&self, rule: &str, key: &str, s: &PageState) -> Result<()> {
        self.db().execute(
            "INSERT INTO page_state
                 (rule, key, hash, etag, last_modified, text, links, noise, structure)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT (rule, key) DO UPDATE SET hash = ?3, etag = ?4, last_modified = ?5,
                 text = ?6, links = ?7, noise = ?8, structure = ?9",
            params![
                rule,
                key,
                s.hash,
                s.etag,
                s.last_modified,
                s.text,
                serde_json::to_string(&s.links).expect("strings"),
                s.noise,
                s.structure
            ],
        )?;
        Ok(())
    }

    /// The last screenshot of a page (PNG).
    pub fn page_shot(&self, rule: &str, key: &str) -> Result<Option<Vec<u8>>> {
        self.db()
            .query_row(
                "SELECT png FROM page_shot WHERE rule = ?1 AND key = ?2",
                params![rule, key],
                |r| r.get(0),
            )
            .optional()
    }

    /// Keep the last screenshot of a page.
    pub fn set_page_shot(&self, rule: &str, key: &str, png: &[u8]) -> Result<()> {
        self.db().execute(
            "INSERT INTO page_shot (rule, key, png) VALUES (?1, ?2, ?3)
             ON CONFLICT (rule, key) DO UPDATE SET png = ?3",
            params![rule, key, png],
        )?;
        Ok(())
    }

    /// Record a change found by comparison.
    pub fn add_change(&self, job: JobId, rule: &str, c: &ChangeRecord) -> Result<()> {
        self.db().execute(
            "INSERT INTO change
                 (job, rule, url, at_ms, ratio, significant, diff, structure, visual, highlight)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                job.0,
                rule,
                c.url,
                c.at_ms,
                c.ratio,
                c.significant,
                c.diff,
                c.structure,
                c.visual,
                c.highlight
            ],
        )?;
        Ok(())
    }

    /// Changes found in a job.
    pub fn changes(&self, job: JobId) -> Result<Vec<ChangeRecord>> {
        let db = self.db();
        let mut st = db.prepare(
            "SELECT url, at_ms, ratio, significant, diff, structure, visual, highlight
             FROM change WHERE job = ?1 ORDER BY id",
        )?;
        st.query_map([job.0], |r| {
            Ok(ChangeRecord {
                url: r.get(0)?,
                at_ms: r.get(1)?,
                ratio: r.get(2)?,
                significant: r.get(3)?,
                diff: r.get(4)?,
                structure: r.get(5)?,
                visual: r.get(6)?,
                highlight: r.get(7)?,
            })
        })?
        .collect()
    }

    /// The last change a sink is not told about: the newest change when
    /// the sink was first seen. A new sink does not get old changes.
    pub fn alert_since(&self, sink: &str) -> Result<i64> {
        let db = self.db();
        db.execute(
            "INSERT OR IGNORE INTO alert_sink (name, since)
             VALUES (?1, (SELECT COALESCE(MAX(id), 0) FROM change))",
            [sink],
        )?;
        db.query_row(
            "SELECT since FROM alert_sink WHERE name = ?1",
            [sink],
            |r| r.get(0),
        )
    }

    /// Significant changes after `since` not yet sent to `sink`, with
    /// fewer than `max_attempts` tries, oldest first.
    pub fn pending_alerts(
        &self,
        sink: &str,
        since: i64,
        max_attempts: u32,
    ) -> Result<Vec<StoredChange>> {
        self.stored_changes(
            "WHERE c.significant = 1 AND c.id > ?2
               AND NOT EXISTS (SELECT 1 FROM alert_sent s
                   WHERE s.change = c.id AND s.sink = ?1
                     AND (s.sent_ms IS NOT NULL OR s.attempts >= ?3))
             ORDER BY c.id",
            params![sink, since, max_attempts],
        )
    }

    /// The last `limit` changes sent to `sink`, newest first.
    pub fn sent_alerts(&self, sink: &str, limit: usize) -> Result<Vec<StoredChange>> {
        self.stored_changes(
            "JOIN alert_sent s ON s.change = c.id AND s.sink = ?1
             WHERE s.sent_ms IS NOT NULL ORDER BY c.id DESC LIMIT ?2",
            params![sink, limit as i64],
        )
    }

    fn stored_changes(&self, tail: &str, p: impl rusqlite::Params) -> Result<Vec<StoredChange>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT c.id, c.rule, c.url, c.at_ms, c.ratio, c.significant, c.diff,
                    c.structure, c.visual
             FROM change c {tail}"
        ))?;
        st.query_map(p, |r| {
            Ok(StoredChange {
                id: r.get(0)?,
                rule: r.get(1)?,
                change: ChangeRecord {
                    url: r.get(2)?,
                    at_ms: r.get(3)?,
                    ratio: r.get(4)?,
                    significant: r.get(5)?,
                    diff: r.get(6)?,
                    structure: r.get(7)?,
                    visual: r.get(8)?,
                    highlight: None,
                },
            })
        })?
        .collect()
    }

    /// Note one try to send `change` to `sink`. Returns the number of
    /// tries so far.
    pub fn note_alert(
        &self,
        change: i64,
        sink: &str,
        outcome: std::result::Result<(), &str>,
        now_ms: i64,
    ) -> Result<u32> {
        let (sent, error) = match outcome {
            Ok(()) => (Some(now_ms), None),
            Err(e) => (None, Some(e)),
        };
        let db = self.db();
        db.execute(
            "INSERT INTO alert_sent (change, sink, attempts, sent_ms, error)
             VALUES (?1, ?2, 1, ?3, ?4)
             ON CONFLICT (change, sink) DO UPDATE SET
                 attempts = attempts + 1, sent_ms = excluded.sent_ms, error = excluded.error",
            params![change, sink, sent, error],
        )?;
        db.query_row(
            "SELECT attempts FROM alert_sent WHERE change = ?1 AND sink = ?2",
            params![change, sink],
            |r| r.get::<_, i64>(0).map(|n| n as u32),
        )
    }

    /// What was tried for `sink`: (change, tries, sent at, last error),
    /// oldest first.
    pub fn alert_log(&self, sink: &str) -> Result<Vec<AlertLog>> {
        let db = self.db();
        let mut st = db.prepare(
            "SELECT change, attempts, sent_ms, error FROM alert_sent WHERE sink = ?1 ORDER BY change",
        )?;
        st.query_map([sink], |r| {
            Ok(AlertLog {
                change: r.get(0)?,
                attempts: r.get::<_, i64>(1)? as u32,
                sent_ms: r.get(2)?,
                error: r.get(3)?,
            })
        })?
        .collect()
    }

    /// Record a suggestion to ignore a region of a page.
    pub fn add_suggestion(&self, rule: &str, url: &str, region: &str, at_ms: i64) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO suggestion (rule, url, region, at_ms) VALUES (?1, ?2, ?3, ?4)",
            params![rule, url, region, at_ms],
        )?;
        Ok(())
    }

    /// Suggestions for a rule: (url, region).
    pub fn suggestions(&self, rule: &str) -> Result<Vec<(String, String)>> {
        let db = self.db();
        let mut st =
            db.prepare("SELECT url, region FROM suggestion WHERE rule = ?1 ORDER BY url, region")?;
        st.query_map([rule], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
    }

    /// Counts for a job.
    pub fn progress(&self, job: JobId) -> Result<Progress> {
        let db = self.db();
        let mut p = Progress::default();
        let mut st = db.prepare(
            "SELECT state, kind, count(*) FROM item WHERE job = ?1 GROUP BY state, kind",
        )?;
        let rows = st.query_map([job.0], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? as u64,
            ))
        })?;
        for row in rows {
            let (state, kind, n) = row?;
            match state.as_str() {
                "pending" | "fetching" => p.pending += n,
                "done" => {
                    p.done += n;
                    if kind == "page" {
                        p.pages_done += n;
                    }
                }
                "failed" => p.failed += n,
                _ => p.skipped += n,
            }
        }
        p.finished = db
            .query_row("SELECT finished_ms FROM job WHERE id = ?1", [job.0], |r| {
                r.get::<_, Option<i64>>(0)
            })
            .optional()?
            .flatten()
            .is_some();
        Ok(p)
    }

    /// Notes of items in a state, for reports: (url, note).
    pub fn notes(&self, job: JobId, state: &str) -> Result<Vec<(String, String)>> {
        let db = self.db();
        let mut st = db.prepare(
            "SELECT url, coalesce(note, '') FROM item WHERE job = ?1 AND state = ?2 ORDER BY id",
        )?;
        st.query_map(params![job.0, state], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_dedup_hosts_and_resume() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q.db");
        let q = Queue::open(&path).unwrap();
        let j = q.new_job("r", 0).unwrap();
        assert!(
            q.add(j, "a", "https://a/", Kind::Page, "document", 0, None, "a")
                .unwrap()
        );
        assert!(
            !q.add(j, "a", "https://a/", Kind::Page, "document", 0, None, "a")
                .unwrap()
        );
        q.add(j, "b", "https://a/b", Kind::Page, "document", 1, None, "a")
            .unwrap();
        q.add(
            j,
            "c",
            "https://a/c.css",
            Kind::Requisite,
            "style",
            0,
            Some("https://a/"),
            "a",
        )
        .unwrap();
        q.add(j, "d", "https://d/", Kind::Page, "document", 0, None, "d")
            .unwrap();
        let Next::Item(first) = q.next(j, 10).unwrap() else {
            panic!()
        };
        assert_eq!(
            first.url, "https://a/c.css",
            "requisites of the depth first"
        );
        q.set(first.id, "done", None).unwrap();
        // Host a is held: d comes next although a/ is older.
        q.hold_host(j, "a", 100, 1).unwrap();
        let Next::Item(second) = q.next(j, 10).unwrap() else {
            panic!()
        };
        assert_eq!(second.url, "https://d/");
        q.set(second.id, "done", None).unwrap();
        assert!(matches!(q.next(j, 10).unwrap(), Next::WaitUntil(100)));
        let Next::Item(third) = q.next(j, 100).unwrap() else {
            panic!()
        };
        assert_eq!(third.url, "https://a/");
        // The process stops while `third` is being fetched.
        drop(q);
        let q = Queue::open(&path).unwrap();
        let p = q.progress(j).unwrap();
        assert_eq!((p.pending, p.done, p.pages_done), (2, 2, 1));
        assert_eq!(q.unfinished().unwrap(), vec![(j, "r".to_owned())]);
        let Next::Item(again) = q.next(j, 100).unwrap() else {
            panic!()
        };
        assert_eq!(again.url, "https://a/");
        q.retry(again.id, 1, 500, "503").unwrap();
        let Next::Item(b) = q.next(j, 100).unwrap() else {
            panic!()
        };
        assert_eq!(b.url, "https://a/b");
        q.set(b.id, "skipped", Some("robots.txt")).unwrap();
        assert!(matches!(q.next(j, 100).unwrap(), Next::WaitUntil(500)));
        assert_eq!(q.pages(j).unwrap(), 3);
        q.finish(j, 1).unwrap();
        assert!(q.progress(j).unwrap().finished);
        assert!(q.unfinished().unwrap().is_empty());
    }
}
