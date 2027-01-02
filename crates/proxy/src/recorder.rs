// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Groups recorded exchanges into page captures and writes them to the
//! store.
//!
//! A request for a document (`Sec-Fetch-Dest: document`, or an HTML
//! `Accept` without fetch metadata) opens a page. Later requests whose
//! `Referer` is that page, or a file already in it (a font named by a
//! style sheet), join it. A document for a URL whose page is still open
//! joins that page, so a challenge followed by the real page is one
//! capture. Anything else becomes a capture of its own. A page is written
//! once it has had no new exchange for [`ProxyConfig::page_idle`].
//!
//! [`ProxyConfig::page_idle`]: crate::ProxyConfig::page_idle

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferovault_store::{CaptureId, Exchange, Header, Manifest, Store};
use tokio::sync::Notify;

use ferovault_rules::{Facts, Role, RuleId, RuleSet, Verdict};

use crate::challenge;
use crate::tee::{Copied, Kept};

/// One finished exchange, already stripped.
#[derive(Debug)]
pub struct Recorded {
    /// Start, milliseconds since the Unix epoch.
    pub started_at: i64,
    /// Request method.
    pub method: String,
    /// Canonical URL.
    pub url: String,
    /// Stored request headers.
    pub request_headers: Vec<Header>,
    /// Stored request body.
    pub request_body: Option<Vec<u8>>,
    /// Why a request body is not stored.
    pub request_note: Option<String>,
    /// Response status.
    pub status: u16,
    /// Stored response headers.
    pub response_headers: Vec<Header>,
    /// The response body copy.
    pub response_body: Copied,
    /// A document request (a page load).
    pub is_document: bool,
    /// Canonical referer without fragment.
    pub referer: Option<String>,
    /// The request looked logged in.
    pub logged_in: bool,
    /// The response is a challenge or block page.
    pub challenge: Option<&'static str>,
    /// The rule that archives its URL; None for a marked exchange no rule
    /// covers.
    pub rule: Option<RuleId>,
    /// Marked through the admin API: kept whatever the criteria say.
    pub marked: bool,
}

struct Page {
    page_url: String,
    captured_at: i64,
    exchanges: Vec<Recorded>,
    /// Files added by the crawler, such as a screenshot: (kind, bytes).
    attachments: Vec<(String, Vec<u8>)>,
    last: Instant,
}

#[derive(Default)]
struct State {
    next: u64,
    pages: HashMap<u64, Page>,
    /// URL to the open page that holds it.
    by_url: HashMap<String, u64>,
}

/// Called with each capture id after it is written, on a blocking thread.
pub type OnWritten = Arc<dyn Fn(&Store, CaptureId) + Send + Sync>;

/// Collects exchanges and writes captures.
pub struct Recorder {
    store: Store,
    rules: Arc<RuleSet>,
    on_written: Option<OnWritten>,
    idle: Duration,
    state: Mutex<State>,
    in_flight: AtomicUsize,
    idle_notify: Notify,
    written: AtomicU64,
    errors: AtomicU64,
    rejected: AtomicU64,
}

impl Recorder {
    /// A recorder writing to `store`.
    pub fn new(
        store: Store,
        rules: Arc<RuleSet>,
        idle: Duration,
        on_written: Option<OnWritten>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            rules,
            on_written,
            idle,
            state: Mutex::new(State::default()),
            in_flight: AtomicUsize::new(0),
            idle_notify: Notify::new(),
            written: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
        })
    }

    /// An exchange started; [`add`](Self::add) must follow.
    pub fn begin(&self) {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
    }

    fn end(&self) {
        if self.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.idle_notify.notify_waiters();
        }
    }

    /// Add a finished exchange.
    pub fn add(&self, r: Recorded) {
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let target = if r.is_document {
                s.by_url
                    .get(&r.url)
                    .copied()
                    .filter(|id| s.pages.get(id).is_some_and(|p| p.page_url == r.url))
            } else {
                r.referer.as_ref().and_then(|u| s.by_url.get(u).copied())
            };
            let id = match target {
                Some(id) => id,
                None => {
                    let id = s.next;
                    s.next += 1;
                    s.pages.insert(
                        id,
                        Page {
                            page_url: r.url.clone(),
                            captured_at: r.started_at,
                            exchanges: Vec::new(),
                            attachments: Vec::new(),
                            last: Instant::now(),
                        },
                    );
                    id
                }
            };
            s.by_url.insert(r.url.clone(), id);
            let p = s.pages.get_mut(&id).expect("page exists");
            p.last = Instant::now();
            p.exchanges.push(r);
        }
        self.end();
    }

    /// Add a file to the open capture of `page_url`. False when no capture
    /// of that page is open (it was written already, or never started).
    pub fn attach(&self, page_url: &str, kind: &str, data: Vec<u8>) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(id) = s.by_url.get(page_url).copied() else {
            return false;
        };
        match s.pages.get_mut(&id) {
            Some(p) if p.page_url == page_url => {
                p.attachments.retain(|(k, _)| k != kind);
                p.attachments.push((kind.to_owned(), data));
                p.last = Instant::now();
                true
            }
            _ => false,
        }
    }

    /// Captures written so far.
    pub fn written(&self) -> u64 {
        self.written.load(Ordering::SeqCst)
    }

    /// Captures that could not be written.
    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::SeqCst)
    }

    /// Pages not written because their rule's criteria do not keep them.
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::SeqCst)
    }

    /// Write pages idle for the configured time.
    pub async fn write_idle(&self) {
        let due = self.take(|p| p.last.elapsed() >= self.idle);
        self.write(due).await;
    }

    /// Wait (up to `wait`) for exchanges in progress, then write every
    /// open page.
    pub async fn flush(&self, wait: Duration) {
        self.settle(wait).await;
        let all = self.take(|_| true);
        self.write(all).await;
    }

    /// Wait (up to `wait`) for exchanges in progress, then write the open
    /// capture of `page_url` now, leaving the others open. Its id, if it
    /// was written.
    pub async fn write_page(&self, page_url: &str, wait: Duration) -> Option<CaptureId> {
        self.settle(wait).await;
        let page = self.take(|p| p.page_url == page_url);
        self.write(page).await.into_iter().flatten().next()
    }

    async fn settle(&self, wait: Duration) {
        let deadline = tokio::time::Instant::now() + wait;
        while self.in_flight.load(Ordering::SeqCst) > 0 {
            let n = self.idle_notify.notified();
            if self.in_flight.load(Ordering::SeqCst) == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, n).await.is_err() {
                break;
            }
        }
    }

    fn take(&self, due: impl Fn(&Page) -> bool) -> Vec<Page> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<u64> = s
            .pages
            .iter()
            .filter(|(_, p)| due(p))
            .map(|(id, _)| *id)
            .collect();
        let mut out = Vec::new();
        for id in ids {
            if let Some(p) = s.pages.remove(&id) {
                out.push(p);
            }
        }
        let State { pages, by_url, .. } = &mut *s;
        by_url.retain(|_, id| pages.contains_key(id));
        out
    }

    /// Write pages; the id of each one written.
    async fn write(&self, pages: Vec<Page>) -> Vec<Option<CaptureId>> {
        let mut ids = Vec::new();
        for p in pages {
            let store = self.store.clone();
            let url = p.page_url.clone();
            let hook = self.on_written.clone();
            let rules = self.rules.clone();
            let job = move || {
                let id = commit(&store, &rules, p)?;
                if let (Some(h), Some(id)) = (hook, id) {
                    h(&store, id);
                }
                Ok::<_, ferovault_store::Error>(id)
            };
            match tokio::task::spawn_blocking(job).await {
                Ok(Ok(Some(id))) => {
                    self.written.fetch_add(1, Ordering::SeqCst);
                    ids.push(Some(id));
                }
                Ok(Ok(None)) => {
                    self.rejected.fetch_add(1, Ordering::SeqCst);
                    ids.push(None);
                }
                Ok(Err(e)) => {
                    self.errors.fetch_add(1, Ordering::SeqCst);
                    tracing::error!(page = %url, error = %e, "capture not written");
                    ids.push(None);
                }
                Err(e) => {
                    self.errors.fetch_add(1, Ordering::SeqCst);
                    tracing::error!(page = %url, error = %e, "capture writer failed");
                    ids.push(None);
                }
            }
        }
        ids
    }
}

/// The value of a stored response header.
fn header<'a>(e: &'a Recorded, name: &str) -> Option<&'a str> {
    e.response_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value.as_bytes()).ok())
}

/// Check an exchange against its rule's criteria. A marked exchange is
/// kept: it was asked for by name.
fn verdict(rules: &RuleSet, e: &Recorded, role: Role) -> Verdict {
    let Some(rule) = e.rule.filter(|_| !e.marked) else {
        return Verdict::Keep;
    };
    let kept = match &e.response_body {
        Copied::Complete(k) => Some(k),
        _ => None,
    };
    let content_type = header(e, "content-type");
    let is_html = content_type.is_some_and(|c| {
        let c = c.to_ascii_lowercase();
        c.starts_with("text/html") || c.starts_with("application/xhtml")
    });
    // The decoded page, for language, text and selector criteria. A
    // spooled page is checked on its first bytes.
    let html = match kept {
        Some(k) if role == Role::Main && e.is_document && is_html => {
            let enc = header(e, "content-encoding");
            let decoded = if k.spooled.is_none() {
                challenge::decode_all(enc, &k.head, PAGE_LIMIT)
            } else {
                None
            }
            .or_else(|| challenge::decode(enc, &k.head));
            decoded.map(|d| String::from_utf8_lossy(&d).into_owned())
        }
        _ => None,
    };
    let facts = Facts {
        status: e.status,
        content_type,
        size: kept.map(Kept::len),
        last_modified: header(e, "last-modified"),
        depth: None,
        page: html.as_deref().map(|html| ferovault_rules::Page {
            html,
            content_language: header(e, "content-language"),
        }),
    };
    rules.check(rule, &facts, role)
}

/// Largest page decoded whole for criteria.
const PAGE_LIMIT: usize = 32 << 20;

/// Write a page capture. None: the deciding rule's criteria do not keep
/// it.
fn commit(
    store: &Store,
    rules: &RuleSet,
    mut p: Page,
) -> ferovault_store::Result<Option<CaptureId>> {
    p.exchanges.sort_by_key(|e| e.started_at);
    // The final document for the page URL is the page; everything else in
    // the capture is a file it needs. Without a document, every exchange
    // stands on its own.
    let doc = p
        .exchanges
        .iter()
        .rposition(|e| e.is_document && e.url == p.page_url);
    let verdicts: Vec<Verdict> = p
        .exchanges
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let role = match doc {
                Some(d) if d != i => Role::Requisite,
                _ => Role::Main,
            };
            verdict(rules, e, role)
        })
        .collect();
    if let Some(d) = doc
        && let Verdict::Reject { criterion, detail } = &verdicts[d]
    {
        tracing::info!(page = %p.page_url, criterion, detail = %detail, "page not kept by its rule's criteria");
        return Ok(None);
    }
    let mut m = Manifest::new(&p.page_url, p.captured_at);
    // The page decides the rule (none for a marked page no rule covers);
    // without a page, the first exchange kept.
    let decider = doc.map(|d| &p.exchanges[d]).or_else(|| {
        p.exchanges
            .iter()
            .zip(&verdicts)
            .find(|(_, v)| v.keeps())
            .map(|(e, _)| e)
    });
    let Some(decider) = decider else {
        return Ok(None);
    };
    m.rule = decider.rule.map(|r| rules.rule(r).name.clone());
    m.collection = decider
        .rule
        .and_then(|r| rules.collection(r).map(str::to_owned));
    m.private = p.exchanges.iter().any(|e| e.logged_in);
    // The final page decides: a challenge that was then solved is fine.
    m.failed = doc
        .and_then(|d| p.exchanges[d].challenge)
        .map(str::to_owned);
    let mut batch = store.batch();
    for (e, v) in p.exchanges.into_iter().zip(verdicts) {
        let mut notes: Vec<String> = e.request_note.into_iter().collect();
        let keep_body = match v {
            Verdict::Keep => true,
            Verdict::KeepWithoutBody(why) => {
                notes.push(why);
                false
            }
            Verdict::Reject { .. } => continue,
        };
        let request_body = match &e.request_body {
            Some(b) if !b.is_empty() => Some(batch.put(b)?),
            _ => None,
        };
        let response_body = match e.response_body {
            Copied::Complete(_) if !keep_body => None,
            Copied::Complete(k) if k.is_empty() => None,
            Copied::Complete(Kept {
                spooled: Some(s), ..
            }) => Some(batch.put_spooled(s)?),
            Copied::Complete(k) => Some(batch.put(&k.head)?),
            Copied::TooLarge => {
                notes.push("response too large".into());
                None
            }
            Copied::Incomplete => {
                notes.push("response incomplete".into());
                None
            }
        };
        m.exchanges.push(Exchange {
            started_at: e.started_at,
            method: e.method,
            url: e.url,
            request_headers: e.request_headers,
            request_body,
            status: e.status,
            response_headers: e.response_headers,
            response_body,
            body_note: if notes.is_empty() {
                None
            } else {
                Some(notes.join("; "))
            },
        });
    }
    if m.exchanges.is_empty() {
        return Ok(None);
    }
    for (kind, data) in p.attachments {
        let hash = batch.put(&data)?;
        m.attachments
            .push(ferovault_store::Attachment { kind, hash });
    }
    batch.commit(&m).map(Some)
}
