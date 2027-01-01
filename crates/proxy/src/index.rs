// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The in-memory replay index, built from the store's manifests at start and
//! extended as captures are written.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use ferovault_store::{CaptureId, Hash, Header, Store};
use ferovault_urlnorm::{CanonicalUrl, canonical};

use crate::ProxyConfig;
use crate::keys;

/// One replayable exchange.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Its capture.
    pub capture: CaptureId,
    /// When the exchange started, milliseconds since the Unix epoch.
    pub at: i64,
    /// Request method.
    pub method: String,
    /// Canonical URL.
    pub url: String,
    /// The request's `Range` header, for stored partial responses.
    pub range: Option<String>,
    /// Response status.
    pub status: u16,
    /// Stored response headers.
    pub headers: Vec<Header>,
    /// Response body.
    pub body: Option<Hash>,
}

impl Entry {
    /// A response header.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value.as_bytes()).ok())
    }

    fn is_image(&self) -> bool {
        self.header("content-type")
            .is_some_and(|c| c.trim().to_ascii_lowercase().starts_with("image/"))
    }
}

#[derive(Default)]
struct Inner {
    entries: Vec<Entry>,
    exact: HashMap<String, Vec<usize>>,
    norm: HashMap<String, Vec<usize>>,
    site: HashMap<String, Vec<usize>>,
    /// (method, skeleton) to images.
    images: HashMap<String, Vec<(usize, Vec<u64>)>>,
    hosts: HashSet<String>,
    captures: HashSet<CaptureId>,
}

/// Lookup by tier. Readers do not block each other.
#[derive(Default)]
pub struct ReplayIndex {
    inner: RwLock<Inner>,
}

/// The keys of a request, computed once.
pub struct RequestKeys {
    pub exact: String,
    pub norm: String,
    pub site: Option<String>,
    pub skeleton: (String, Vec<u64>),
}

impl RequestKeys {
    /// Keys for a request.
    pub fn new(
        cfg: &ProxyConfig,
        method: &str,
        url: &CanonicalUrl,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Self {
        let site = cfg.site_rule(url).map(|(id, r)| {
            format!(
                "{} {}",
                id.0,
                keys::site(r, method, url, content_type, body, &cfg.params)
            )
        });
        let (s, n) = keys::skeleton(url.as_str());
        Self {
            exact: keys::exact(method, url, body),
            norm: keys::normalised(method, url, content_type, body, &cfg.params),
            site,
            skeleton: (format!("{method} {s}"), n),
        }
    }
}

/// Which tier answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tier {
    /// Method, URL and body hash.
    Exact,
    /// Normalised URL and body.
    Normalised,
    /// A per-site rule.
    Site,
    /// A recorded variant of an image.
    ImageVariant,
}

impl Tier {
    /// Name used in the `x-ferovault-tier` header.
    pub fn name(self) -> &'static str {
        match self {
            Tier::Exact => "exact",
            Tier::Normalised => "normalised",
            Tier::Site => "site",
            Tier::ImageVariant => "image-variant",
        }
    }
}

impl ReplayIndex {
    /// Build the index from every capture in `store`.
    pub fn load(store: &Store, cfg: &ProxyConfig) -> ferovault_store::Result<Self> {
        let idx = Self::default();
        for c in store.captures()? {
            idx.add(store, cfg, c.id)?;
        }
        Ok(idx)
    }

    /// Add one capture. Failed captures, and exchanges that cannot be
    /// replayed (304, missing bodies), are left out.
    pub fn add(
        &self,
        store: &Store,
        cfg: &ProxyConfig,
        id: CaptureId,
    ) -> ferovault_store::Result<()> {
        if self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .captures
            .contains(&id)
        {
            return Ok(());
        }
        let m = store.manifest(id)?;
        let mut prepared = Vec::new();
        if m.failed.is_none() {
            for e in &m.exchanges {
                if e.status == 304
                    || e.status < 200
                    || (e.body_note.is_some() && e.response_body.is_none())
                {
                    continue;
                }
                let Ok(url) = canonical(&e.url) else {
                    continue;
                };
                let req_body = match e.request_body {
                    Some(h) => Some(store.get(&h)?),
                    None => None,
                };
                let ct = e
                    .request_headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                    .and_then(|h| {
                        std::str::from_utf8(h.value.as_bytes())
                            .ok()
                            .map(str::to_owned)
                    });
                let range = e
                    .request_headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("range"))
                    .and_then(|h| {
                        std::str::from_utf8(h.value.as_bytes())
                            .ok()
                            .map(str::to_owned)
                    });
                let k = RequestKeys::new(cfg, &e.method, &url, ct.as_deref(), req_body.as_deref());
                let entry = Entry {
                    capture: id,
                    at: e.started_at,
                    method: e.method.clone(),
                    url: url.as_str().to_owned(),
                    range,
                    status: e.status,
                    headers: e.response_headers.clone(),
                    body: e.response_body,
                };
                prepared.push((entry, k, url.authority()));
            }
        }
        let mut w = self.inner.write().unwrap_or_else(|e| e.into_inner());
        w.captures.insert(id);
        for (entry, k, host) in prepared {
            let i = w.entries.len();
            let image = entry.is_image() && entry.status == 200 && entry.method == "GET";
            w.entries.push(entry);
            w.exact.entry(k.exact).or_default().push(i);
            w.norm.entry(k.norm).or_default().push(i);
            if let Some(s) = k.site {
                w.site.entry(s).or_default().push(i);
            }
            if image {
                w.images
                    .entry(k.skeleton.0)
                    .or_default()
                    .push((i, k.skeleton.1));
            }
            w.hosts.insert(host);
        }
        Ok(())
    }

    /// Whether anything was recorded on `authority` (`host` or
    /// `host:port`, as in a canonical URL).
    pub fn has_host(&self, authority: &str) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .hosts
            .contains(authority)
    }

    /// Number of replayable exchanges.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// The best entry for a request: the first tier with a match, and
    /// within it the capture nearest to `as_of` (None: the newest).
    /// `range` is the request's `Range` header; `image` says whether the
    /// request asks for an image.
    /// Captures for which `usable` says no (in the trash, deleted) are
    /// passed over.
    pub fn find(
        &self,
        k: &RequestKeys,
        range: Option<&str>,
        image: bool,
        as_of: Option<i64>,
        usable: &dyn Fn(CaptureId) -> bool,
    ) -> Option<(Entry, Tier)> {
        let r = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let pick = |ids: &[usize]| -> Option<Entry> {
            // A stored partial response only answers the same Range.
            let usable: Vec<&Entry> = ids
                .iter()
                .map(|i| &r.entries[*i])
                .filter(|e| usable(e.capture))
                .filter(|e| e.status != 206 || (range.is_some() && e.range.as_deref() == range))
                .collect();
            // A full response answers a Range request too, so prefer one.
            let full: Vec<&Entry> = usable.iter().copied().filter(|e| e.status != 206).collect();
            let pool = if range.is_some() && !full.is_empty() {
                full
            } else {
                usable
            };
            choose(&pool, as_of).cloned()
        };
        for (map, key, tier) in [
            (&r.exact, Some(&k.exact), Tier::Exact),
            (&r.norm, Some(&k.norm), Tier::Normalised),
            (&r.site, k.site.as_ref(), Tier::Site),
        ] {
            if let Some(ids) = key.and_then(|key| map.get(key))
                && let Some(e) = pick(ids)
            {
                return Some((e, tier));
            }
        }
        if image && let Some(cands) = r.images.get(&k.skeleton.0) {
            let best = cands
                .iter()
                .filter(|(i, _)| usable(r.entries[*i].capture))
                .filter_map(|(i, nums)| keys::variant_score(&k.skeleton.1, nums).map(|s| (s, *i)))
                .min_by_key(|(s, i)| (*s, std::cmp::Reverse(r.entries[*i].at)));
            if let Some((_, i)) = best {
                return Some((r.entries[i].clone(), Tier::ImageVariant));
            }
        }
        None
    }
}

/// Newest, or for Time travel the latest at or before `as_of`, else the
/// earliest after it.
fn choose<'a>(pool: &[&'a Entry], as_of: Option<i64>) -> Option<&'a Entry> {
    match as_of {
        None => pool.iter().copied().max_by_key(|e| e.at),
        Some(t) => pool
            .iter()
            .copied()
            .filter(|e| e.at <= t)
            .max_by_key(|e| e.at)
            .or_else(|| pool.iter().copied().min_by_key(|e| e.at)),
    }
}
