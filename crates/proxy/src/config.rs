// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! What the proxy intercepts and records.

use std::sync::Arc;
use std::time::Duration;

use ferovault_rules::{Decision, Replay, RuleId, RuleSet};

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

/// Proxy settings.
///
/// What is recorded comes from the archive rules: a host is intercepted if
/// a rule could archive a URL on it, a response is recorded if a rule
/// archives its URL, and the deciding rule's criteria decide what is kept
/// (see the `rules` crate).
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    /// The archive rules.
    pub rules: Arc<RuleSet>,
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
    /// Freeze `Date` and `Math.random` in replayed pages in Offline and
    /// Time travel mode.
    pub freeze_clock: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            rules: Arc::new(RuleSet::empty()),
            never_intercept: Vec::new(),
            trackers: Trackers::default(),
            params: ParamLists::default(),
            max_body: 4 << 30,
            spill_body_at: 1 << 20,
            max_request_body: 4 << 20,
            page_idle: Duration::from_secs(10),
            upstream: Upstream::Platform,
            mode: Mode::Live,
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
        self.rules.may_archive_site(&site)
    }

    /// Whether a marked page (or one of its files) at `url` may be
    /// recorded without a rule: not a tracker, and neither on the
    /// never-intercept list nor never archived.
    pub fn may_mark(&self, url: &CanonicalUrl) -> bool {
        if self.trackers.contains(url.host()) {
            return false;
        }
        let n = url.normalised(&self.params);
        !self.never_intercept.iter().any(|p| p.may_match_site(&n))
            && !matches!(
                self.rules.decide_normalised(&n),
                ferovault_rules::Decision::NeverArchive { .. }
            )
    }

    /// Whether `site` is on the never-intercept list.
    pub fn is_never_intercepted(&self, site: &CanonicalUrl) -> bool {
        self.never_intercept.iter().any(|p| p.may_match_site(site))
    }

    /// The replay settings for `url`: those of the rule that archives it.
    pub fn site_rule(&self, url: &CanonicalUrl) -> Option<(RuleId, &Replay)> {
        self.rules.replay_for(&url.normalised(&self.params))
    }

    /// The rule to record a response for `url` under, if any.
    pub fn records(&self, url: &CanonicalUrl) -> Option<RuleId> {
        if self.trackers.contains(url.host()) {
            return None;
        }
        let n = url.normalised(&self.params);
        if self.never_intercept.iter().any(|p| p.may_match_site(&n)) {
            return None;
        }
        match self.rules.decide_normalised(&n) {
            Decision::Archive(id) => Some(id),
            _ => None,
        }
    }
}
