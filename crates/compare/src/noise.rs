// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Noise suggestions: a region that changes in several checks in a row is
//! probably a date, a counter or an ad.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Checks in a row with a change in a region before it is suggested.
pub const STREAK: u32 = 3;

/// How many checks in a row each region has changed, for one page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Noise {
    streaks: BTreeMap<String, u32>,
}

impl Noise {
    /// Record one check: the regions that changed in it (empty if the page
    /// was unchanged). Returns the regions that reach [`STREAK`] now, to
    /// suggest once.
    pub fn record(&mut self, changed: &BTreeSet<String>) -> Vec<String> {
        self.streaks.retain(|r, _| changed.contains(r));
        let mut suggest = Vec::new();
        for r in changed {
            let n = self.streaks.entry(r.clone()).or_insert(0);
            *n += 1;
            if *n == STREAK {
                suggest.push(r.clone());
            }
        }
        suggest
    }

    /// The current streak of a region.
    pub fn streak(&self, region: &str) -> u32 {
        self.streaks.get(region).copied().unwrap_or(0)
    }

    /// For storing between checks.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("plain data")
    }

    /// Read stored state back; bad state starts afresh.
    pub fn from_json(s: &str) -> Self {
        serde_json::from_str(s).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn three_in_a_row() {
        let mut n = Noise::default();
        assert!(n.record(&set(&["time", "#ad"])).is_empty());
        assert!(n.record(&set(&["time"])).is_empty());
        assert_eq!(n.record(&set(&["time", "#ad"])), vec!["time"]);
        // Once only, and #ad restarted after the break.
        assert!(n.record(&set(&["time", "#ad"])).is_empty());
        assert_eq!(n.streak("#ad"), 2);
        // An unchanged check breaks every streak.
        n.record(&set(&[]));
        assert_eq!(n.streak("time"), 0);
        let back = Noise::from_json(&n.to_json());
        assert_eq!(back, n);
    }
}
