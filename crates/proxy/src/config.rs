// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! What the proxy intercepts and records.

use std::time::Duration;

use ferovault_urlnorm::{CanonicalUrl, ParamLists, Pattern, canonical};
use rustls::pki_types::CertificateDer;

use crate::Mode;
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

/// Replay settings for the sites a pattern matches (until the rules crate,
/// step 2a, reads them from rule files).
#[derive(Clone, Debug)]
pub struct SiteRule {
    /// The URLs it applies to.
    pub site: Pattern,
    /// Query parameters ignored when matching, such as a session id.
    pub ignore_params: Vec<String>,
    /// JSON keys ignored in request bodies, at any depth, such as
    /// timestamps and request ids.
    pub ignore_json_keys: Vec<String>,
    /// Match requests without looking at their body.
    pub ignore_body: bool,
    /// Freeze the clock on these pages in Offline and Time travel mode.
    /// None: the proxy default.
    pub freeze_clock: Option<bool>,
}

impl SiteRule {
    /// A rule for `site` that changes nothing yet.
    pub fn new(site: Pattern) -> Self {
        Self {
            site,
            ignore_params: Vec::new(),
            ignore_json_keys: Vec::new(),
            ignore_body: false,
            freeze_clock: None,
        }
    }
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
    pub max_body: u64,
    /// Response bodies longer than this are written to disk while they
    /// stream, instead of being held in memory.
    pub spill_body_at: usize,
    /// Largest request body kept.
    pub max_request_body: usize,
    /// A page's capture is written once this long has passed without a
    /// new exchange for it.
    pub page_idle: Duration,
    /// How upstream certificates are checked.
    pub upstream: Upstream,
    /// The mode at start; [`RunningProxy::set_mode`] changes it.
    ///
    /// [`RunningProxy::set_mode`]: crate::RunningProxy::set_mode
    pub mode: Mode,
    /// Per-site replay settings. The first matching rule applies.
    pub sites: Vec<SiteRule>,
    /// Freeze `Date` and `Math.random` in replayed pages in Offline and
    /// Time travel mode.
    pub freeze_clock: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            record: Vec::new(),
            exclude: Vec::new(),
            never_intercept: Vec::new(),
            trackers: Trackers::default(),
            params: ParamLists::default(),
            max_body: 4 << 30,
            spill_body_at: 1 << 20,
            max_request_body: 4 << 20,
            page_idle: Duration::from_secs(10),
            upstream: Upstream::Platform,
            mode: Mode::Live,
            sites: Vec::new(),
            freeze_clock: true,
        }
    }
}

impl ProxyConfig {
    /// Whether to decrypt traffic to `host` (`host` or `host:port` from a
    /// `CONNECT`) in `mode`. `archived` says whether the archive has
    /// anything for that host.
    ///
    /// - The never-intercept list always wins.
    /// - Offline and Time travel decrypt every other host, so that every
    ///   request gets an answer from the archive and none goes out.
    /// - Archive first and Live with fallback add the archived hosts to the
    ///   record hosts (PLAN.md, question 2).
    /// - Trackers are not decrypted in the live modes.
    pub fn intercepts(&self, mode: Mode, scheme: &str, host: &str, archived: bool) -> bool {
        let Ok(site) = canonical(&format!("{scheme}://{host}/")) else {
            return false;
        };
        if self.is_never_intercepted(&site) {
            return false;
        }
        if mode.is_offline() {
            return true;
        }
        if self.trackers.contains(site.host()) {
            return false;
        }
        if archived && matches!(mode, Mode::ArchiveFirst | Mode::LiveWithFallback) {
            return true;
        }
        self.record.iter().any(|p| p.may_match_site(&site))
    }

    /// Whether `site` is on the never-intercept list.
    pub fn is_never_intercepted(&self, site: &CanonicalUrl) -> bool {
        self.never_intercept.iter().any(|p| p.may_match_site(site))
    }

    /// The first site rule for `url`.
    pub fn site_rule(&self, url: &CanonicalUrl) -> Option<&SiteRule> {
        let n = url.normalised(&self.params);
        self.sites.iter().find(|r| r.site.matches(&n))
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
