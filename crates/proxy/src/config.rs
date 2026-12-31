// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! What the proxy intercepts and records.

use std::time::Duration;

use ferovault_urlnorm::{CanonicalUrl, ParamLists, Pattern, canonical};
use rustls::pki_types::CertificateDer;

use crate::trackers::Trackers;

/// How upstream certificates are checked.
#[derive(Clone, Debug, Default)]
pub enum Upstream {
    /// The operating system's verifier and trust store.
    #[default]
    Platform,
    /// Only these roots (tests, or a closed network).
    Roots(Vec<CertificateDer<'static>>),
}

/// Proxy settings.
///
/// Until the rules crate (step 2a) the record list is a plain list of URL
/// patterns: a host is intercepted if a pattern could match a URL on it, and
/// a response is recorded if its normalised URL matches a pattern and no
/// exclude pattern.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    /// URLs to record.
    pub record: Vec<Pattern>,
    /// URLs never to record, even when `record` matches.
    pub exclude: Vec<Pattern>,
    /// Hosts never to decrypt. Always wins.
    pub never_intercept: Vec<Pattern>,
    /// Analytics and advertising hosts: never intercepted or recorded.
    pub trackers: Trackers,
    /// Parameter lists for the normalised form used in matching.
    pub params: ParamLists,
    /// Largest response body kept. Larger bodies still reach the browser
    /// in full; the exchange is recorded without its body.
    pub max_body: usize,
    /// Largest request body kept.
    pub max_request_body: usize,
    /// A page's capture is written once this long has passed without a
    /// new exchange for it.
    pub page_idle: Duration,
    /// How upstream certificates are checked.
    pub upstream: Upstream,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            record: Vec::new(),
            exclude: Vec::new(),
            never_intercept: Vec::new(),
            trackers: Trackers::default(),
            params: ParamLists::default(),
            max_body: 64 << 20,
            max_request_body: 4 << 20,
            page_idle: Duration::from_secs(10),
            upstream: Upstream::Platform,
        }
    }
}

impl ProxyConfig {
    /// Whether to decrypt traffic to `host` (`host` or `host:port` from a
    /// `CONNECT`, or a plain HTTP request's host).
    pub fn intercepts(&self, scheme: &str, host: &str) -> bool {
        let Ok(site) = canonical(&format!("{scheme}://{host}/")) else {
            return false;
        };
        if self.trackers.contains(site.host()) {
            return false;
        }
        if self.never_intercept.iter().any(|p| p.may_match_site(&site)) {
            return false;
        }
        self.record.iter().any(|p| p.may_match_site(&site))
    }

    /// Whether to record a response for `url`, which is already canonical.
    pub fn records(&self, url: &CanonicalUrl) -> bool {
        if self.trackers.contains(url.host()) {
            return false;
        }
        let n = url.normalised(&self.params);
        if self.never_intercept.iter().any(|p| p.may_match_site(&n)) {
            return false;
        }
        self.record.iter().any(|p| p.matches(&n)) && !self.exclude.iter().any(|p| p.matches(&n))
    }
}
