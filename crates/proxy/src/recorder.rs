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
}

struct Page {
    page_url: String,
    captured_at: i64,
    exchanges: Vec<Recorded>,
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
    on_written: Option<OnWritten>,
    idle: Duration,
    state: Mutex<State>,
    in_flight: AtomicUsize,
    idle_notify: Notify,
    written: AtomicU64,
    errors: AtomicU64,
}

impl Recorder {
    /// A recorder writing to `store`.
    pub fn new(store: Store, idle: Duration, on_written: Option<OnWritten>) -> Arc<Self> {
        Arc::new(Self {
            store,
            on_written,
            idle,
            state: Mutex::new(State::default()),
            in_flight: AtomicUsize::new(0),
            idle_notify: Notify::new(),
            written: AtomicU64::new(0),
            errors: AtomicU64::new(0),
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

    /// Captures written so far.
    pub fn written(&self) -> u64 {
        self.written.load(Ordering::SeqCst)
    }

    /// Captures that could not be written.
    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::SeqCst)
    }

    /// Write pages idle for the configured time.
    pub async fn write_idle(&self) {
        let due = self.take(|p| p.last.elapsed() >= self.idle);
        self.write(due).await;
    }

    /// Wait (up to `wait`) for exchanges in progress, then write every
    /// open page.
    pub async fn flush(&self, wait: Duration) {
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
        let all = self.take(|_| true);
        self.write(all).await;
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

    async fn write(&self, pages: Vec<Page>) {
        for p in pages {
            let store = self.store.clone();
            let url = p.page_url.clone();
            let hook = self.on_written.clone();
            let job = move || {
                let id = commit(&store, p)?;
                if let Some(h) = hook {
                    h(&store, id);
                }
                Ok::<_, ferovault_store::Error>(())
            };
            match tokio::task::spawn_blocking(job).await {
                Ok(Ok(())) => {
                    self.written.fetch_add(1, Ordering::SeqCst);
                }
                Ok(Err(e)) => {
                    self.errors.fetch_add(1, Ordering::SeqCst);
                    tracing::error!(page = %url, error = %e, "capture not written");
                }
                Err(e) => {
                    self.errors.fetch_add(1, Ordering::SeqCst);
                    tracing::error!(page = %url, error = %e, "capture writer failed");
                }
            }
        }
    }
}

fn commit(store: &Store, mut p: Page) -> ferovault_store::Result<CaptureId> {
    p.exchanges.sort_by_key(|e| e.started_at);
    let mut m = Manifest::new(&p.page_url, p.captured_at);
    m.private = p.exchanges.iter().any(|e| e.logged_in);
    // The final page decides: a challenge that was then solved is fine.
    m.failed = p
        .exchanges
        .iter()
        .rev()
        .find(|e| e.is_document && e.url == p.page_url)
        .and_then(|e| e.challenge)
        .map(str::to_owned);
    let mut batch = store.batch();
    for e in p.exchanges {
        let request_body = match &e.request_body {
            Some(b) if !b.is_empty() => Some(batch.put(b)?),
            _ => None,
        };
        let mut notes: Vec<String> = e.request_note.into_iter().collect();
        let response_body = match e.response_body {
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
    batch.commit(&m)
}
