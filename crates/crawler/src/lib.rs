// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The crawler: a job queue with the HTTP engine (DESIGN.md, Crawler).
//! All fetches go through the proxy, so a crawl is recorded, filtered and
//! stored like a normal visit. The Chromium engine comes in step 2c.
//!
//! A job crawls one rule:
//!
//! - It starts at the rule's `crawl.start` URLs (or its include patterns
//!   that are plain URLs).
//! - It follows links the same rule archives, breadth first, up to
//!   `crawl.depth`. It stops queuing pages at `crawl.max_pages`.
//! - It fetches the files each page needs (style sheets, scripts, images)
//!   if any rule archives them, with the page as `Referer`, so the proxy
//!   stores them in the page's capture.
//!
//! It is polite:
//!
//! - robots.txt is obeyed unless the rule says `robots = false`. Its
//!   `crawl-delay` is honoured.
//! - One request at a time, and per host no more often than `crawl.rate`
//!   (default 1 per second).
//! - On 429 or 503 the host waits (`Retry-After`, else exponential), and the
//!   URL is retried up to [`MAX_ATTEMPTS`] times.
//! - Hosts on private, loopback or link-local addresses are refused unless
//!   the rule says `private_network = true`.
//!
//! The [`scheduler`] runs rules with a `schedule`, on time across restarts.
//!
//! The queue is in SQLite. After a restart, [`Crawler::unfinished`] lists
//! the jobs to resume with [`Crawler::run`]. What was fetched is not
//! fetched again.

mod alerts;
mod chromium;
pub mod cron;
mod fetch;
mod links;
pub mod mark;
mod private;
mod queue;
pub mod robots;
mod sampler;
pub mod scheduler;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferovault_rules::{Decision, Engine, RuleId, RuleSet, schema};
use ferovault_urlnorm::{CanonicalUrl, ParamLists, canonical};
use tokio::sync::watch;
use url::Url;

pub use chromium::{
    Browser, ChromiumConfig, ChromiumError, LoadOptions, Loaded, SHOT_MAX_HEIGHT, SHOT_WIDTH,
    spki_pin,
};
pub use fetch::{FetchConfig, FetchError, Fetched, Fetcher, PAGE_KEEP, Purpose};
pub use links::{Found, MetaRobots, find as find_links};
pub use private::is_private;
pub use queue::{JobId, Kind, Progress};
pub use robots::Robots;
pub use sampler::HttpSampler;

pub use alerts::{AlertReport, MAX_ALERT_TRIES};
use ferovault_compare::site::{PageVersion, page_verdict};
use ferovault_compare::structure::{Structure, compare_structure};
use ferovault_compare::visual::{Image, compare_images, highlight};
use ferovault_compare::{Noise, Step as CompareStep, Text, Verdict, conditional_headers};
pub use queue::{AlertLog, ChangeRecord, PageState, StoredChange};
use queue::{Item, Next, Queue};

/// Tries per URL before it is given up.
pub const MAX_ATTEMPTS: u32 = 5;

/// Longest wait after 429 or 503, whatever `Retry-After` says.
pub const MAX_BACKOFF: Duration = Duration::from_secs(3600);

/// Crawler errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The queue database.
    #[error("crawl queue: {0}")]
    Queue(#[from] rusqlite::Error),
    /// TLS settings.
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
    /// No such rule in the rule set.
    #[error("no rule named {0:?}")]
    NoRule(String),
    /// The rule gives no place to start.
    #[error("rule {0:?} has no crawl.start URLs and no plain URL in include")]
    NoStart(String),
    /// No such job.
    #[error("no crawl job {0}")]
    NoJob(i64),
}

/// What a run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Pages fetched in this run.
    pub pages: u64,
    /// Requisites fetched in this run.
    pub requisites: u64,
    /// Requests answered 429 or 503 and retried later.
    pub backoffs: u64,
    /// URLs given up.
    pub failed: u64,
    /// URLs not fetched because robots.txt disallows them.
    pub robots_skipped: u64,
    /// URLs refused for their private address.
    pub private_refused: u64,
    /// Pages loaded in Chromium (also counted in `pages`).
    pub chromium_pages: u64,
    /// Pages new since the last run of the rule, or changed (by the
    /// comparison steps of DESIGN.md).
    pub changed: u64,
    /// Pages found unchanged by comparison (the sum of the three below).
    pub unchanged: u64,
    /// ... because the server answered 304.
    pub unchanged_conditional: u64,
    /// ... because the body hash is the same.
    pub unchanged_hash: u64,
    /// ... because the readable text is the same.
    pub unchanged_text: u64,
    /// Changed pages at or above the rule's `alert_at`.
    pub significant: u64,
    /// Regions that changed in several checks in a row: (page, region).
    pub suggestions: Vec<(String, String)>,
    /// Changed pages whose structure changed (step 4).
    pub structure_changes: u64,
    /// Changed pages whose screenshot changed (step 5).
    pub visual_changes: u64,
    /// Screenshots stored with their capture (`screenshots = true`).
    pub screenshots_archived: u64,
    /// Screenshots the proxy had no open capture for.
    pub screenshots_lost: u64,
    /// Alerts delivered at the end of the run (this run's changes and
    /// retries).
    pub alerts_sent: u64,
    /// Alerts that failed at the end of the run.
    pub alerts_failed: u64,
    /// The run stopped because it was asked to, not because it finished.
    pub stopped: bool,
}

/// The crawler.
pub struct Crawler {
    queue: Queue,
    fetcher: Fetcher,
    rules: Arc<RuleSet>,
    params: ParamLists,
    chromium: Option<ChromiumConfig>,
}

impl std::fmt::Debug for Crawler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crawler")
            .field("fetcher", &self.fetcher)
            .finish()
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn ms(d: Duration) -> i64 {
    d.as_millis().min(i64::MAX as u128) as i64
}

/// `Retry-After`: seconds or an HTTP date.
pub fn retry_after(value: &str, now_ms: i64) -> Option<Duration> {
    let v = value.trim();
    if let Ok(secs) = v.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let fmt = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    let t = time::PrimitiveDateTime::parse(v, &fmt).ok()?.assume_utc();
    let at = (t.unix_timestamp_nanos() / 1_000_000) as i64;
    Some(Duration::from_millis(
        at.saturating_sub(now_ms).max(0) as u64
    ))
}

/// The wait after the `n`th 429 or 503 in a row without `Retry-After`:
/// 1 s, 2 s, 4 s, ... up to 512 s.
pub fn backoff(n: u32) -> Duration {
    Duration::from_secs(1u64 << n.saturating_sub(1).min(9))
}

/// Per-origin state for one run.
#[derive(Default)]
struct Origin {
    robots: Option<Robots>,
    robots_failures: u32,
    private: Option<bool>,
}

/// The queue key and host of a URL: normalised, without fragment.
fn key(url: &CanonicalUrl, params: &ParamLists) -> (String, String) {
    (url.normalised(params).as_str().to_owned(), url.authority())
}

fn origin(u: &Url) -> String {
    u.origin().ascii_serialization()
}

/// Where a crawl of this rule starts.
fn start_urls(spec: &schema::RuleSpec) -> Vec<String> {
    let starts: Vec<String> = spec
        .crawl
        .as_ref()
        .map(|c| c.start.clone())
        .unwrap_or_default();
    if !starts.is_empty() {
        return starts;
    }
    spec.include
        .iter()
        .filter(|p| !p.contains('*') && !p.starts_with("re:") && p.contains("://"))
        .cloned()
        .collect()
}

impl Crawler {
    /// Open the queue at `db` (created if missing).
    pub fn open(
        db: impl AsRef<Path>,
        fetch: FetchConfig,
        rules: Arc<RuleSet>,
    ) -> Result<Self, Error> {
        Ok(Self {
            queue: Queue::open(db)?,
            fetcher: Fetcher::new(fetch)?,
            rules,
            params: ParamLists::default(),
            chromium: None,
        })
    }

    /// Use Chromium for rules with `engine = "chromium"` or `"auto"`.
    /// Without it, `auto` uses HTTP only and `chromium` pages fail.
    pub fn with_chromium(mut self, cfg: ChromiumConfig) -> Self {
        self.chromium = Some(cfg);
        self
    }

    /// A new job for the rule named `rule`, with its start URLs queued.
    pub fn start(&self, rule: &str) -> Result<JobId, Error> {
        let id = self
            .rules
            .find(rule)
            .ok_or_else(|| Error::NoRule(rule.into()))?;
        let job = self.queue.new_job(rule, now_ms())?;
        let mut added = 0;
        for s in start_urls(self.rules.rule(id)) {
            if let Ok(u) = canonical(&s)
                && self.decide(&u) == Some(id)
            {
                let (k, host) = key(&u, &self.params);
                if self
                    .queue
                    .add(job, &k, u.as_str(), Kind::Page, "document", 0, None, &host)?
                {
                    added += 1;
                }
            }
        }
        if added == 0 {
            self.queue.finish(job, now_ms())?;
            return Err(Error::NoStart(rule.into()));
        }
        Ok(job)
    }

    /// Jobs not finished, oldest first: resume them with [`Crawler::run`].
    pub fn unfinished(&self) -> Result<Vec<(JobId, String)>, Error> {
        Ok(self.queue.unfinished()?)
    }

    /// Counts for a job.
    pub fn progress(&self, job: JobId) -> Result<Progress, Error> {
        Ok(self.queue.progress(job)?)
    }

    /// URLs in a state (`failed`, `skipped`, `done`), with their note.
    pub fn notes(&self, job: JobId, state: &str) -> Result<Vec<(String, String)>, Error> {
        Ok(self.queue.notes(job, state)?)
    }

    fn decide(&self, u: &CanonicalUrl) -> Option<RuleId> {
        match self.rules.decide_normalised(&u.normalised(&self.params)) {
            Decision::Archive(r) => Some(r),
            _ => None,
        }
    }

    /// Run a job until its queue is empty or `stop` turns true. A stopped
    /// or interrupted job can be run again later.
    pub async fn run(&self, job: JobId, mut stop: watch::Receiver<bool>) -> Result<Report, Error> {
        let name = self.queue.rule(job)?.ok_or(Error::NoJob(job.0))?;
        let rule = self
            .rules
            .find(&name)
            .ok_or_else(|| Error::NoRule(name.clone()))?;
        let crawl = self.rules.rule(rule).crawl.clone().unwrap_or_default();
        let limits = Limits {
            depth: crawl.depth.unwrap_or(schema::DEFAULT_DEPTH),
            pages: crawl.max_pages.unwrap_or(schema::DEFAULT_MAX_PAGES),
        };
        let interval = crawl
            .rate
            .map(|r| r.per / r.count.max(1))
            .unwrap_or(Duration::from_secs(1));
        let spec_cmp = self.rules.rule(rule).compare.clone();
        let cmp = CompareOpts {
            // Checked when the rules were loaded.
            ignore: spec_cmp
                .as_ref()
                .map(|c| {
                    c.ignore
                        .iter()
                        .filter_map(|s| scraper::Selector::parse(s).ok())
                        .collect()
                })
                .unwrap_or_default(),
            alert: spec_cmp
                .as_ref()
                .and_then(|c| c.alert_at)
                .map(|p| p.0 / 100.0),
            conditional: spec_cmp.as_ref().is_none_or(|c| c.conditional),
            structure: spec_cmp.as_ref().is_some_and(|c| c.structure),
            visual: spec_cmp.as_ref().is_some_and(|c| c.visual),
        };
        let mut origins: HashMap<String, Origin> = HashMap::new();
        let mut report = Report::default();
        // The browser lives for this run and is closed at its end.
        let mut engines = Engines::default();
        loop {
            if *stop.borrow() {
                report.stopped = true;
                if let Some(b) = engines.browser.take() {
                    b.close().await;
                }
                return Ok(report);
            }
            let it = match self.queue.next(job, now_ms())? {
                Next::Item(it) => it,
                Next::Empty => break,
                Next::WaitUntil(t) => {
                    let wait = Duration::from_millis(t.saturating_sub(now_ms()).max(1) as u64);
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = stop.changed() => {}
                    }
                    continue;
                }
            };
            let Ok(url) = Url::parse(&it.url) else {
                self.queue.set(it.id, "failed", Some("bad URL"))?;
                report.failed += 1;
                continue;
            };
            let o = origins.entry(origin(&url)).or_default();
            // Private addresses first: not even robots.txt is asked.
            if !crawl.private_network {
                if o.private.is_none() {
                    o.private = Some(private::resolves_private(&url).await);
                }
                if o.private == Some(true) {
                    self.queue
                        .set(it.id, "skipped", Some("private network address"))?;
                    report.private_refused += 1;
                    continue;
                }
            }
            if crawl.robots {
                if o.robots.is_none() {
                    match fetch_robots(&self.fetcher, &url).await {
                        Some(r) => o.robots = Some(r),
                        None => {
                            o.robots_failures += 1;
                            if o.robots_failures >= MAX_ATTEMPTS {
                                // RFC 9309: unreachable means disallow all.
                                o.robots = Some(Robots::disallow_all());
                            } else {
                                let wait = backoff(o.robots_failures).max(interval);
                                self.queue
                                    .hold_host(job, &it.host, now_ms() + ms(wait), 0)?;
                                self.queue.retry(
                                    it.id,
                                    it.attempts,
                                    0,
                                    "robots.txt unavailable",
                                )?;
                                continue;
                            }
                        }
                    }
                    // robots.txt was a request too: wait for the host.
                    self.queue
                        .hold_host(job, &it.host, now_ms() + ms(interval), 0)?;
                    self.queue.release(it.id)?;
                    continue;
                }
                let robots = o.robots.as_ref().expect("set above");
                let path = match url.query() {
                    Some(q) => format!("{}?{q}", url.path()),
                    None => url.path().to_owned(),
                };
                if !robots.allowed(&path) {
                    self.queue.set(it.id, "skipped", Some("robots.txt"))?;
                    report.robots_skipped += 1;
                    continue;
                }
            }
            let gap = match o.robots.as_ref().and_then(|r| r.crawl_delay) {
                Some(d) if d > interval => d.min(Duration::from_secs(60)),
                _ => interval,
            };
            let step = Step {
                job,
                rule,
                it: &it,
                url: &url,
                gap,
                limits,
                crawl: &crawl,
                cmp: &cmp,
            };
            self.fetch_item(&step, &mut engines, &mut report).await?;
        }
        if let Some(b) = engines.browser.take() {
            b.close().await;
        }
        self.queue.finish(job, now_ms())?;
        // Alerts for this run's changes, and retries of earlier ones.
        let a = self.send_alerts().await?;
        report.alerts_sent = a.sent;
        report.alerts_failed = a.failed + a.given_up;
        Ok(report)
    }

    /// The browser for this run, started on first use.
    async fn browser<'e>(&self, eng: &'e mut Engines) -> Result<&'e Browser, String> {
        if eng.browser.is_none() {
            if let Some(e) = &eng.failed {
                return Err(e.clone());
            }
            let Some(cfg) = &self.chromium else {
                return Err("Chromium is not configured".into());
            };
            let fc = self.fetcher.config();
            match Browser::start(cfg, fc.proxy, &fc.token).await {
                Ok(b) => eng.browser = Some(b),
                Err(e) => {
                    tracing::warn!(error = %e, "Chromium did not start");
                    eng.failed = Some(e.to_string());
                    return Err(e.to_string());
                }
            }
        }
        Ok(eng.browser.as_ref().expect("started above"))
    }

    /// Load a page in Chromium. A broken browser is dropped, so the next
    /// page starts a new one.
    async fn chromium_load(
        &self,
        s: &Step<'_>,
        eng: &mut Engines,
        report: &mut Report,
    ) -> Result<Loaded, String> {
        let o = LoadOptions {
            referer: s.it.referer.as_deref(),
            cookie: s.crawl.consent_cookie.as_deref(),
            click: s.crawl.consent_click.as_deref(),
            screenshot: s.cmp.visual || s.crawl.screenshots,
        };
        let b = self.browser(eng).await?;
        match b.load(s.url.as_str(), o).await {
            Ok(l) => {
                // The capture of the page is still open in the proxy (it
                // waits `page_idle` after the last request): add the
                // screenshot to it.
                if s.crawl.screenshots
                    && let Some(png) = &l.screenshot
                {
                    match self.fetcher.attach(s.url, "screenshot", png).await {
                        Ok(204) => report.screenshots_archived += 1,
                        Ok(st) => {
                            tracing::warn!(url = %s.url, status = st, "screenshot not archived");
                            report.screenshots_lost += 1;
                        }
                        Err(e) => {
                            tracing::warn!(url = %s.url, error = %e, "screenshot not archived");
                            report.screenshots_lost += 1;
                        }
                    }
                }
                Ok(l)
            }
            Err(e) => {
                if matches!(e, ChromiumError::Protocol(_))
                    && let Some(b) = eng.browser.take()
                {
                    b.close().await;
                }
                Err(e.to_string())
            }
        }
    }

    /// 429 or 503: hold the host and put the item back (or give up).
    fn hold_back(
        &self,
        s: &Step<'_>,
        status: u16,
        retry: Option<&str>,
        report: &mut Report,
    ) -> Result<(), Error> {
        let done = now_ms();
        let level = self.queue.backoff(s.job, &s.it.host)? + 1;
        let wait = retry
            .and_then(|v| retry_after(v, done))
            .unwrap_or_else(|| backoff(level))
            .min(MAX_BACKOFF)
            .max(s.gap);
        self.queue
            .hold_host(s.job, &s.it.host, done + ms(wait), level)?;
        report.backoffs += 1;
        let note = format!("status {status}");
        if s.it.attempts + 1 >= MAX_ATTEMPTS {
            self.queue.set(s.it.id, "failed", Some(&note))?;
            report.failed += 1;
        } else {
            self.queue.retry(s.it.id, s.it.attempts + 1, 0, &note)?;
        }
        Ok(())
    }

    /// A request failed: retry later, or give up.
    fn failed(
        &self,
        s: &Step<'_>,
        error: &str,
        fatal: bool,
        report: &mut Report,
    ) -> Result<(), Error> {
        tracing::info!(url = %s.url, error, "fetch failed");
        let done = now_ms();
        let level = self.queue.backoff(s.job, &s.it.host)?;
        self.queue
            .hold_host(s.job, &s.it.host, done + ms(s.gap), level)?;
        let attempts = s.it.attempts + 1;
        if fatal || attempts >= MAX_ATTEMPTS {
            self.queue.set(s.it.id, "failed", Some(error))?;
            report.failed += 1;
        } else {
            self.queue
                .retry(s.it.id, attempts, done + ms(backoff(attempts)), error)?;
        }
        Ok(())
    }

    /// Steps 2 to 5 of the comparison for a page just fetched, then keep
    /// what was seen for the next run. Steps 4 and 5 run only for pages
    /// whose text changed, and only when the rule asks for them.
    fn observe(
        &self,
        s: &Step<'_>,
        old: Option<PageState>,
        seen: Seen<'_>,
        report: &mut Report,
    ) -> Result<(), Error> {
        let Some(k) = self.page_key(&s.it.url) else {
            return Ok(());
        };
        let rule = &self.rules.rule(s.rule).name;
        let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, seen.body)
            .as_ref()
            .to_vec();
        let text = seen.html.map(|h| Text::from_html(h, &s.cmp.ignore));
        let verdict = old.as_ref().map(|o| {
            page_verdict(
                &PageVersion {
                    hash: o.hash.clone(),
                    text: o.text.as_deref().and_then(|j| Text::from_json(j).ok()),
                },
                &PageVersion {
                    hash: hash.clone(),
                    text: text.clone(),
                },
                s.cmp.alert,
            )
        });
        let structure = match (s.cmp.structure, seen.html) {
            (true, Some(h)) => Some(Structure::from_html(h, &s.it.url, seen.headers.as_deref())),
            _ => None,
        };
        let mut deep = Deep::default();
        if verdict.as_ref().is_some_and(Verdict::changed) {
            if let (Some(new), Some(prev)) = (
                &structure,
                old.as_ref()
                    .and_then(|o| o.structure.as_deref())
                    .and_then(Structure::from_json),
            ) {
                let d = compare_structure(&prev, new);
                if !d.is_empty() {
                    report.structure_changes += 1;
                    deep.structure = Some(d.to_string());
                }
            }
            if let (Some(new), Some(prev)) = (seen.shot, self.queue.page_shot(rule, &k)?) {
                match (Image::from_png(&prev), Image::from_png(new)) {
                    (Ok(a), Ok(b)) => {
                        let d = compare_images(&a, &b);
                        if !d.is_empty() {
                            report.visual_changes += 1;
                            deep.highlight = Some(highlight(&b, &d).to_png());
                        }
                        deep.visual = Some(d.to_string());
                    }
                    (a, b) => {
                        tracing::warn!(old = ?a.err(), new = ?b.err(), "screenshot not readable")
                    }
                }
            }
        }
        if let Some(png) = seen.shot {
            self.queue.set_page_shot(rule, &k, png)?;
        }
        let mut noise = old
            .as_ref()
            .and_then(|o| o.noise.as_deref())
            .map(Noise::from_json)
            .unwrap_or_default();
        self.note_verdict(s, rule, verdict.as_ref(), deep, &mut noise, report)?;
        self.queue.set_page_state(
            rule,
            &k,
            &PageState {
                hash,
                etag: seen.etag.map(str::to_owned),
                last_modified: seen.last_modified.map(str::to_owned),
                text: text.map(|t| t.to_json()),
                links: seen.links.to_vec(),
                noise: Some(noise.to_json()),
                structure: structure.map(|s| s.to_json()),
            },
        )?;
        Ok(())
    }

    /// Count a verdict, record a change, update the noise streaks and keep
    /// new suggestions. `None` is a page seen for the first time.
    fn note_verdict(
        &self,
        s: &Step<'_>,
        rule: &str,
        verdict: Option<&Verdict>,
        deep: Deep,
        noise: &mut Noise,
        report: &mut Report,
    ) -> Result<(), Error> {
        let regions = match verdict {
            None => {
                report.changed += 1;
                return Ok(());
            }
            Some(Verdict::Unchanged(step)) => {
                report.unchanged += 1;
                match step {
                    CompareStep::Conditional => report.unchanged_conditional += 1,
                    CompareStep::Hash => report.unchanged_hash += 1,
                    CompareStep::Text => report.unchanged_text += 1,
                }
                Default::default()
            }
            Some(v @ Verdict::Changed(c)) => {
                report.changed += 1;
                if c.significant {
                    report.significant += 1;
                }
                self.queue.add_change(
                    s.job,
                    rule,
                    &ChangeRecord {
                        url: s.it.url.clone(),
                        at_ms: now_ms(),
                        ratio: c.ratio,
                        significant: c.significant,
                        diff: v.to_string(),
                        structure: deep.structure,
                        visual: deep.visual,
                        highlight: deep.highlight,
                    },
                )?;
                c.regions.clone()
            }
        };
        for region in noise.record(&regions) {
            self.queue
                .add_suggestion(rule, &s.it.url, &region, now_ms())?;
            report.suggestions.push((s.it.url.clone(), region));
        }
        Ok(())
    }

    fn page_key(&self, url: &str) -> Option<String> {
        canonical(url).ok().map(|u| key(&u, &self.params).0)
    }

    /// Changes found in a job.
    pub fn changes(&self, job: JobId) -> Result<Vec<ChangeRecord>, Error> {
        Ok(self.queue.changes(job)?)
    }

    /// Regions suggested for ignoring in a rule: (page, region).
    pub fn suggestions(&self, rule: &str) -> Result<Vec<(String, String)>, Error> {
        Ok(self.queue.suggestions(rule)?)
    }

    /// Queue the links of a page one level deeper.
    fn follow(&self, s: &Step<'_>, links: &[String]) -> Result<(), Error> {
        if s.it.depth >= s.limits.depth {
            return Ok(());
        }
        for u in links {
            let next = Queued {
                kind: Kind::Page,
                dest: "document",
                depth: s.it.depth + 1,
                referer: Some(&s.it.url),
            };
            self.enqueue(s.job, s.rule, u, next, s.limits)?;
        }
        Ok(())
    }

    /// A page with the Chromium engine only.
    async fn chromium_page(
        &self,
        s: &Step<'_>,
        eng: &mut Engines,
        report: &mut Report,
    ) -> Result<(), Error> {
        let l = match self.chromium_load(s, eng, report).await {
            Ok(l) => l,
            Err(e) => {
                // Without a browser there is nothing to retry.
                let fatal = eng.failed.is_some() || self.chromium.is_none();
                return self.failed(s, &format!("Chromium: {e}"), fatal, report);
            }
        };
        match l.status {
            Some(st @ (429 | 503)) => {
                return self.hold_back(s, st, l.retry_after.as_deref(), report);
            }
            None => return self.failed(s, "Chromium: no response", false, report),
            Some(_) => {}
        }
        self.queue
            .hold_host(s.job, &s.it.host, now_ms() + ms(s.gap), 0)?;
        report.pages += 1;
        report.chromium_pages += 1;
        self.queue.set(
            s.it.id,
            "done",
            Some(&format!("status {}, Chromium", l.status.unwrap_or(0))),
        )?;
        let old = match self.page_key(&s.it.url) {
            Some(k) => self.queue.page_state(&self.rules.rule(s.rule).name, &k)?,
            None => None,
        };
        let dom = l.html.as_deref().unwrap_or("");
        self.observe(s, old, Seen::rendered(dom, &l), report)?;
        self.follow(s, &l.links)
    }

    async fn fetch_item(
        &self,
        s: &Step<'_>,
        eng: &mut Engines,
        report: &mut Report,
    ) -> Result<(), Error> {
        let (it, url) = (s.it, s.url);
        let page = it.kind == Kind::Page;
        if page && s.crawl.engine == Engine::Chromium {
            return self.chromium_page(s, eng, report).await;
        }
        let rule_name = &self.rules.rule(s.rule).name;
        let old = match (page, self.page_key(&it.url)) {
            (true, Some(k)) => self.queue.page_state(rule_name, &k)?,
            _ => None,
        };
        // Step 1: ask whether the page changed since the last run.
        let extra = match (&old, s.cmp.conditional) {
            (Some(o), true) => conditional_headers(o.etag.as_deref(), o.last_modified.as_deref()),
            _ => Vec::new(),
        };
        let p = Purpose {
            dest: if page {
                "document"
            } else {
                static_dest(&it.dest)
            },
            referer: it.referer.as_deref(),
            record: true,
            keep: if page { PAGE_KEEP } else { 0 },
            cookie: s.crawl.consent_cookie.as_deref(),
            extra: &extra,
            attach: None,
            mark: false,
        };
        let r = match self.fetcher.get(url, p).await {
            Ok(r) => r,
            Err(e) => {
                let fatal = matches!(e, FetchError::Tls(_) | FetchError::Url(_));
                return self.failed(s, &e.to_string(), fatal, report);
            }
        };
        if matches!(r.status, 429 | 503) {
            return self.hold_back(s, r.status, r.header("retry-after"), report);
        }
        self.queue
            .hold_host(s.job, &it.host, now_ms() + ms(s.gap), 0)?;
        if page {
            report.pages += 1;
        } else {
            report.requisites += 1;
        }
        let mut note = format!("status {}", r.status);
        // Not modified: nothing downloaded; its links are followed as
        // they were last time.
        if r.status == 304
            && !extra.is_empty()
            && let Some(o) = old
        {
            self.queue.set(it.id, "done", Some(&note))?;
            let mut noise = o.noise.as_deref().map(Noise::from_json).unwrap_or_default();
            self.note_verdict(
                s,
                rule_name,
                Some(&Verdict::Unchanged(CompareStep::Conditional)),
                Deep::default(),
                &mut noise,
                report,
            )?;
            if let Some(k) = self.page_key(&it.url) {
                let kept = PageState {
                    noise: Some(noise.to_json()),
                    ..o.clone()
                };
                self.queue.set_page_state(rule_name, &k, &kept)?;
            }
            return self.follow(s, &o.links);
        }
        // Redirects: the target takes the item's place.
        if (300..400).contains(&r.status) {
            self.queue.set(it.id, "done", Some(&note))?;
            if let Some(to) = r.header("location").and_then(|l| url.join(l).ok()) {
                let next = Queued {
                    kind: it.kind,
                    dest: &it.dest,
                    depth: it.depth,
                    referer: it.referer.as_deref(),
                };
                self.enqueue(s.job, s.rule, to.as_str(), next, s.limits)?;
            }
            return Ok(());
        }
        let is_html = r
            .header("content-type")
            .is_some_and(|c| c.to_ascii_lowercase().contains("html"));
        let (etag, lm) = (r.header("etag"), r.header("last-modified"));
        let headers: Vec<(String, String)> = r
            .headers
            .iter()
            .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        if !page || !is_html || r.status >= 400 {
            if page && r.status < 300 {
                let seen = Seen {
                    body: r.body.as_deref().unwrap_or(&[]),
                    html: None,
                    headers: Some(headers),
                    etag,
                    last_modified: lm,
                    links: &[],
                    shot: None,
                };
                self.observe(s, old, seen, report)?;
            }
            self.queue.set(it.id, "done", Some(&note))?;
            return Ok(());
        }
        let html = String::from_utf8_lossy(r.body.as_deref().unwrap_or(&[])).into_owned();
        // Automatic engine: a page with little text but scripts is loaded
        // again in Chromium. Both loads land in the same capture, and the
        // rendered one is the page.
        if s.crawl.engine == Engine::Auto && self.chromium.is_some() && links::needs_js(&html) {
            tokio::time::sleep(s.gap).await;
            match self.chromium_load(s, eng, report).await {
                Ok(l) if l.status.is_some_and(|st| st < 400) => {
                    report.chromium_pages += 1;
                    self.queue
                        .hold_host(s.job, &it.host, now_ms() + ms(s.gap), 0)?;
                    self.queue
                        .set(it.id, "done", Some(&format!("{note}, Chromium")))?;
                    // Compare what the browser showed, not the empty shell.
                    let dom = l.html.as_deref().unwrap_or("");
                    self.observe(s, old, Seen::rendered(dom, &l), report)?;
                    return self.follow(s, &l.links);
                }
                Ok(l) => note.push_str(&format!(", Chromium status {:?}", l.status)),
                Err(e) => note.push_str(&format!(", Chromium failed: {e}")),
            }
        }
        self.queue.set(it.id, "done", Some(&note))?;
        let (found, _) = links::find(&html, url);
        let seen = Seen {
            body: html.as_bytes(),
            html: Some(&html),
            headers: Some(headers),
            etag,
            last_modified: lm,
            links: &found.links,
            shot: None,
        };
        self.observe(s, old, seen, report)?;
        for (u, dest) in &found.requisites {
            let next = Queued {
                kind: Kind::Requisite,
                dest,
                depth: it.depth,
                referer: Some(&it.url),
            };
            self.enqueue(s.job, s.rule, u, next, s.limits)?;
        }
        self.follow(s, &found.links)
    }

    /// Queue a page the job's rule archives, or a requisite any rule
    /// archives.
    fn enqueue(
        &self,
        job: JobId,
        rule: RuleId,
        url: &str,
        q: Queued<'_>,
        limits: Limits,
    ) -> Result<(), Error> {
        let Ok(u) = canonical(url) else {
            return Ok(());
        };
        let wanted = match q.kind {
            Kind::Page => self.decide(&u) == Some(rule) && self.queue.pages(job)? < limits.pages,
            Kind::Requisite => self.decide(&u).is_some(),
        };
        if wanted {
            let (k, host) = key(&u, &self.params);
            self.queue.add(
                job,
                &k,
                u.as_str(),
                q.kind,
                q.dest,
                q.depth,
                q.referer,
                &host,
            )?;
        }
        Ok(())
    }
}

/// robots.txt for the origin of `url`, fetched through the proxy without
/// recording. None if it must be asked again later (5xx, 429, network).
pub(crate) async fn fetch_robots(fetcher: &Fetcher, url: &Url) -> Option<Robots> {
    let mut at = url.join("/robots.txt").ok()?;
    let p = Purpose {
        dest: "empty",
        referer: None,
        record: false,
        keep: robots::MAX_LEN,
        cookie: None,
        extra: &[],
        attach: None,
        mark: false,
    };
    let token = fetcher.config().product_token().to_owned();
    for _ in 0..5 {
        let r = match fetcher.get(&at, p).await {
            Ok(r) => r,
            Err(e) => {
                tracing::info!(%at, error = %e, "robots.txt unreachable");
                return None;
            }
        };
        match r.status {
            200..=299 => {
                let text = String::from_utf8_lossy(r.body.as_deref().unwrap_or(&[])).into_owned();
                return Some(Robots::parse(&text, &token));
            }
            300..=399 => {
                at = at.join(r.header("location")?).ok()?;
            }
            429 => return None,
            400..=499 => return Some(Robots::allow_all()),
            _ => return None,
        }
    }
    // Too many redirects: RFC 9309 treats that as unavailable (4xx).
    Some(Robots::allow_all())
}

/// One item being fetched.
struct Step<'a> {
    job: JobId,
    rule: RuleId,
    it: &'a Item,
    url: &'a Url,
    gap: Duration,
    limits: Limits,
    crawl: &'a schema::Crawl,
    cmp: &'a CompareOpts,
}

/// A rule's comparison settings, ready to use.
struct CompareOpts {
    ignore: Vec<scraper::Selector>,
    alert: Option<f64>,
    conditional: bool,
    structure: bool,
    visual: bool,
}

/// What a page gave, for the comparison.
struct Seen<'a> {
    /// The body (the rendered DOM for Chromium).
    body: &'a [u8],
    /// The page's HTML, for pages with text.
    html: Option<&'a str>,
    /// Response headers; unknown for pages loaded in Chromium.
    headers: Option<Vec<(String, String)>>,
    etag: Option<&'a str>,
    last_modified: Option<&'a str>,
    links: &'a [String],
    /// A PNG screenshot, for rules with `visual = true`.
    shot: Option<&'a [u8]>,
}

impl<'a> Seen<'a> {
    fn rendered(dom: &'a str, l: &'a Loaded) -> Self {
        Seen {
            body: dom.as_bytes(),
            html: Some(dom),
            headers: None,
            etag: None,
            last_modified: None,
            links: &l.links,
            shot: l.screenshot.as_deref(),
        }
    }
}

/// Steps 4 and 5 for a changed page.
#[derive(Default)]
struct Deep {
    structure: Option<String>,
    visual: Option<String>,
    highlight: Option<Vec<u8>>,
}

/// The Chromium browser of a run, or why it is not there.
#[derive(Default)]
struct Engines {
    browser: Option<Browser>,
    failed: Option<String>,
}

#[derive(Clone, Copy)]
struct Limits {
    depth: u32,
    pages: u64,
}

struct Queued<'a> {
    kind: Kind,
    dest: &'a str,
    depth: u32,
    referer: Option<&'a str>,
}

/// `Sec-Fetch-Dest` values the crawler sends.
fn static_dest(d: &str) -> &'static str {
    match d {
        "style" => "style",
        "script" => "script",
        "image" => "image",
        "document" => "document",
        _ => "empty",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_and_backoff() {
        assert_eq!(retry_after(" 7 ", 0), Some(Duration::from_secs(7)));
        // Thu, 01 Jan 2026 00:00:10 GMT, asked at 00:00:00.
        let now = 1_767_225_600_000;
        assert_eq!(
            retry_after("Thu, 01 Jan 2026 00:00:10 GMT", now),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            retry_after("Thu, 01 Jan 2026 00:00:10 GMT", now + 60_000),
            Some(Duration::ZERO)
        );
        assert_eq!(retry_after("soon", 0), None);
        let b: Vec<u64> = (1..=12).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(b, vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 512, 512]);
    }
}
