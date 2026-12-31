// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Query parameters the normalised form leaves out.

use std::collections::BTreeSet;

/// Why a parameter is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamKind {
    /// Campaign and click tracking, such as `utm_source` or `fbclid`.
    Tracking,
    /// A value that only exists to defeat caches, such as `_=1700000000000`.
    CacheBuster,
}

/// Parameter names left out of the normalised form.
///
/// Names are compared without case. Per-site rules add their own names on
/// top of [`ParamLists::default`], with `ignore_params` in `[rule.replay]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamLists {
    tracking_prefixes: BTreeSet<String>,
    tracking: BTreeSet<String>,
    cache_busters: BTreeSet<String>,
    timestamp_keys: BTreeSet<String>,
}

/// Prefixes of campaign parameters: Google Analytics, Matomo and HubSpot.
/// Matomo's older `pk_` names are listed one by one below, because `pk_`
/// alone would also catch primary keys such as `pk_id`.
const TRACKING_PREFIXES: &[&str] = &["utm_", "mtm_", "hsa_"];

/// Click and campaign identifiers of the large ad and mail platforms.
const TRACKING: &[&str] = &[
    "_ga",
    "_gl",
    "_hsenc",
    "_hsmi",
    "dclid",
    "ef_id",
    "epik",
    "fbclid",
    "gad_source",
    "gbraid",
    "gclid",
    "gclsrc",
    "igshid",
    "li_fat_id",
    "mc_cid",
    "mc_eid",
    "mkt_tok",
    "msclkid",
    "oly_anon_id",
    "oly_enc_id",
    "pk_campaign",
    "pk_cid",
    "pk_content",
    "pk_keyword",
    "pk_kwd",
    "pk_medium",
    "pk_source",
    "rb_clickid",
    "ref_src",
    "s_kwcid",
    "srsltid",
    "ttclid",
    "twclid",
    "vero_conv",
    "vero_id",
    "wbraid",
    "yclid",
];

/// Parameters whose only purpose is a fresh value per request.
const CACHE_BUSTERS: &[&str] = &[
    "_",
    "__cb",
    "_dc",
    "_t",
    "_ts",
    "bust",
    "cache_buster",
    "cache-buster",
    "cachebust",
    "cachebuster",
    "cb",
    "no_cache",
    "nocache",
    "rand",
    "random",
    "rnd",
];

/// Short names that are a cache-buster only when the value is a Unix
/// time in seconds or milliseconds. `t=2` stays; `t=1700000000` goes.
const TIMESTAMP_KEYS: &[&str] = &["t", "time", "timestamp", "ts"];

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

impl Default for ParamLists {
    fn default() -> Self {
        Self {
            tracking_prefixes: set(TRACKING_PREFIXES),
            tracking: set(TRACKING),
            cache_busters: set(CACHE_BUSTERS),
            timestamp_keys: set(TIMESTAMP_KEYS),
        }
    }
}

impl ParamLists {
    /// Lists that leave nothing out: normalising then only sorts the query.
    pub fn empty() -> Self {
        Self {
            tracking_prefixes: BTreeSet::new(),
            tracking: BTreeSet::new(),
            cache_busters: BTreeSet::new(),
            timestamp_keys: BTreeSet::new(),
        }
    }

    /// Also leave out a tracking parameter.
    pub fn with_tracking(mut self, name: &str) -> Self {
        self.tracking.insert(name.to_lowercase());
        self
    }

    /// Also leave out parameters whose name starts with `prefix`.
    pub fn with_tracking_prefix(mut self, prefix: &str) -> Self {
        self.tracking_prefixes.insert(prefix.to_lowercase());
        self
    }

    /// Also leave out a cache-buster.
    pub fn with_cache_buster(mut self, name: &str) -> Self {
        self.cache_busters.insert(name.to_lowercase());
        self
    }

    /// Whether a parameter is left out, and why. `key` is the decoded,
    /// lower-case name; `value` is the raw value.
    pub fn classify(&self, key: &str, value: &str) -> Option<ParamKind> {
        if self.tracking.contains(key) || self.tracking_prefixes.iter().any(|p| key.starts_with(p))
        {
            return Some(ParamKind::Tracking);
        }
        if self.cache_busters.contains(key)
            || (self.timestamp_keys.contains(key) && is_unix_time(value))
        {
            return Some(ParamKind::CacheBuster);
        }
        None
    }
}

/// Seconds or milliseconds between 2001-09-09 and 2286-11-20.
fn is_unix_time(v: &str) -> bool {
    (v.len() == 10 || v.len() == 13) && v.bytes().all(|b| b.is_ascii_digit()) && !v.starts_with('0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify() {
        let l = ParamLists::default();
        assert_eq!(l.classify("utm_source", "x"), Some(ParamKind::Tracking));
        assert_eq!(l.classify("fbclid", "x"), Some(ParamKind::Tracking));
        assert_eq!(
            l.classify("_", "1700000000000"),
            Some(ParamKind::CacheBuster)
        );
        assert_eq!(l.classify("t", "1700000000"), Some(ParamKind::CacheBuster));
        assert_eq!(
            l.classify("t", "1700000000000"),
            Some(ParamKind::CacheBuster)
        );
        assert_eq!(l.classify("t", "2"), None);
        assert_eq!(l.classify("t", "0123456789"), None);
        assert_eq!(l.classify("page", "2"), None);
        assert_eq!(l.classify("v", "1700000000"), None, "versions stay");
        assert_eq!(l.classify("pk_campaign", "x"), Some(ParamKind::Tracking));
        assert_eq!(l.classify("pk_id", "7"), None);
        let l = ParamLists::empty()
            .with_tracking("SID")
            .with_cache_buster("Nonce");
        assert_eq!(l.classify("sid", "1"), Some(ParamKind::Tracking));
        assert_eq!(l.classify("nonce", "1"), Some(ParamKind::CacheBuster));
        assert_eq!(l.classify("utm_source", "x"), None);
    }
}
