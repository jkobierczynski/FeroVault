// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Known analytics and advertising hosts, never archived by default.

/// Hosts (and their subdomains) of common analytics and advertising
/// services. Offline they only need the empty answer from replay (1f).
pub const DEFAULT_TRACKERS: &[&str] = &[
    "google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "googletagservices.com",
    "googlesyndication.com",
    "googleadservices.com",
    "doubleclick.net",
    "adservice.google.com",
    "connect.facebook.net",
    "bat.bing.com",
    "clarity.ms",
    "scorecardresearch.com",
    "quantserve.com",
    "hotjar.com",
    "hotjar.io",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "amplitude.com",
    "heap.io",
    "fullstory.com",
    "newrelic.com",
    "nr-data.net",
    "criteo.com",
    "criteo.net",
    "adnxs.com",
    "taboola.com",
    "outbrain.com",
    "amazon-adsystem.com",
    "adsrvr.org",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "casalemedia.com",
    "moatads.com",
    "chartbeat.com",
    "chartbeat.net",
    "plausible.io",
    "matomo.cloud",
    "xiti.com",
    "cxense.com",
];

/// A set of tracker hosts. A host matches when it is listed or is a
/// subdomain of a listed host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trackers {
    hosts: Vec<String>,
}

impl Default for Trackers {
    fn default() -> Self {
        Self::new(DEFAULT_TRACKERS.iter().copied())
    }
}

impl Trackers {
    /// A set from host names.
    pub fn new<'a>(hosts: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            hosts: hosts
                .into_iter()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
                .collect(),
        }
    }

    /// No trackers.
    pub fn none() -> Self {
        Self { hosts: Vec::new() }
    }

    /// Whether `host` is a tracker.
    pub fn contains(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.hosts.iter().any(|t| {
            host == *t
                || host
                    .strip_suffix(t.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_on_label_boundary() {
        let t = Trackers::default();
        assert!(t.contains("www.google-analytics.com"));
        assert!(t.contains("Google-Analytics.COM."));
        assert!(t.contains("stats.g.doubleclick.net"));
        assert!(!t.contains("notdoubleclick.net"));
        assert!(!t.contains("facebook.net"));
        assert!(!t.contains("example.com"));
        assert!(!Trackers::none().contains("doubleclick.net"));
    }
}
