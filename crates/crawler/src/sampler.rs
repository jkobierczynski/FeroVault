// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The dry run's sample crawl over HTTP, through the proxy, without
//! recording.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ferovault_rules::{Sampled, Sampler};
use url::Url;

use crate::{Fetcher, PAGE_KEEP, Purpose, Robots, fetch_robots, links, private};

/// Fetches a dry run's sample pages. Each request carries the proxy's
/// `no-record` token, so nothing is archived. robots.txt, the rate and the
/// private-address check apply as in a crawl.
///
/// It runs its own small runtime: call it from a plain thread (for
/// example `spawn_blocking`), not from async code.
pub struct HttpSampler {
    fetcher: Fetcher,
    rt: tokio::runtime::Runtime,
    interval: Duration,
    robots: bool,
    private_network: bool,
    cookie: Option<String>,
    origins: HashMap<String, (Option<Robots>, Option<bool>)>,
    last: HashMap<String, Instant>,
}

impl std::fmt::Debug for HttpSampler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSampler").finish_non_exhaustive()
    }
}

impl HttpSampler {
    /// A sampler with a rule's crawl settings.
    pub fn new(fetcher: Fetcher, crawl: &ferovault_rules::Crawl) -> std::io::Result<Self> {
        Ok(Self {
            fetcher,
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            interval: crawl
                .rate
                .map(|r| r.per / r.count.max(1))
                .unwrap_or(Duration::from_secs(1)),
            robots: crawl.robots,
            private_network: crawl.private_network,
            cookie: crawl.consent_cookie.clone(),
            origins: HashMap::new(),
            last: HashMap::new(),
        })
    }
}

impl Sampler for HttpSampler {
    fn fetch(&mut self, url: &str) -> Option<Sampled> {
        let u = Url::parse(url).ok()?;
        let origin = u.origin().ascii_serialization();
        let fetcher = self.fetcher.clone();
        let (robots, private) = self.origins.entry(origin.clone()).or_default();
        if !self.private_network {
            if private.is_none() {
                *private = Some(self.rt.block_on(private::resolves_private(&u)));
            }
            if *private == Some(true) {
                return None;
            }
        }
        if self.robots {
            if robots.is_none() {
                // Unreachable: no sample from this host.
                *robots = Some(
                    self.rt
                        .block_on(fetch_robots(&fetcher, &u))
                        .unwrap_or_else(Robots::disallow_all),
                );
                self.last.insert(origin.clone(), Instant::now());
            }
            let path = match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_owned(),
            };
            if !robots.as_ref().is_some_and(|r| r.allowed(&path)) {
                return None;
            }
        }
        if let Some(t) = self.last.get(&origin) {
            let wait = self.interval.saturating_sub(t.elapsed());
            std::thread::sleep(wait);
        }
        let p = Purpose {
            dest: "document",
            referer: None,
            record: false,
            keep: PAGE_KEEP,
            cookie: self.cookie.as_deref(),
            extra: &[],
            attach: None,
            mark: false,
        };
        let r = self.rt.block_on(fetcher.get(&u, p));
        self.last.insert(origin, Instant::now());
        let r = r.ok()?;
        let html_type = r
            .header("content-type")
            .is_some_and(|c| c.to_ascii_lowercase().contains("html"));
        let html = html_type
            .then(|| String::from_utf8_lossy(r.body.as_deref().unwrap_or(&[])).into_owned());
        let found = html
            .as_deref()
            .map(|h| links::find(h, &u).0.links)
            .unwrap_or_default();
        Some(Sampled {
            status: r.status,
            content_type: r.header("content-type").map(str::to_owned),
            content_language: r.header("content-language").map(str::to_owned),
            last_modified: r.header("last-modified").map(str::to_owned),
            size: r.size,
            html,
            links: found,
        })
    }
}
