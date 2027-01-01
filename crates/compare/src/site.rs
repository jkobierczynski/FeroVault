// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Whole-site comparison: pages added, removed and changed between two
//! versions of a site.

use std::collections::BTreeMap;
use std::fmt;

use crate::{Step, Text, Verdict, compare_text};

/// One page of one version, as far as steps 2 and 3 need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageVersion {
    /// A hash of the body (any hash, the same kind on both sides).
    pub hash: Vec<u8>,
    /// The readable text, for HTML pages.
    pub text: Option<Text>,
}

/// The pages of two versions of a site, sorted by URL.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SiteDiff {
    /// Only in the new version.
    pub added: Vec<String>,
    /// Only in the old version.
    pub removed: Vec<String>,
    /// In both, changed.
    pub changed: Vec<(String, Verdict)>,
    /// In both, the same.
    pub unchanged: Vec<String>,
}

/// Steps 2 and 3 for one page: the hash, then the text. A page without
/// text on either side is changed when its hash differs.
pub fn page_verdict(o: &PageVersion, n: &PageVersion, alert_at: Option<f64>) -> Verdict {
    if o.hash == n.hash {
        return Verdict::Unchanged(Step::Hash);
    }
    match (&o.text, &n.text) {
        (Some(a), Some(b)) => compare_text(a, b, alert_at),
        _ => Verdict::Changed(crate::Change {
            ratio: 1.0,
            words: 0,
            total: 0,
            hunks: Vec::new(),
            regions: Default::default(),
            significant: alert_at.is_some(),
        }),
    }
}

/// Compare two versions of a site, page by page (steps 2 and 3).
pub fn compare_site(
    old: &BTreeMap<String, PageVersion>,
    new: &BTreeMap<String, PageVersion>,
    alert_at: Option<f64>,
) -> SiteDiff {
    let mut d = SiteDiff::default();
    for (url, o) in old {
        let Some(n) = new.get(url) else {
            d.removed.push(url.clone());
            continue;
        };
        let v = page_verdict(o, n, alert_at);
        if v.changed() {
            d.changed.push((url.clone(), v));
        } else {
            d.unchanged.push(url.clone());
        }
    }
    d.added = new
        .keys()
        .filter(|u| !old.contains_key(*u))
        .cloned()
        .collect();
    d
}

impl fmt::Display for SiteDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} added, {} removed, {} changed, {} unchanged",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.unchanged.len()
        )?;
        for u in &self.added {
            writeln!(f, "added {u}")?;
        }
        for u in &self.removed {
            writeln!(f, "removed {u}")?;
        }
        for (u, v) in &self.changed {
            match v {
                Verdict::Changed(c) if c.total > 0 => {
                    writeln!(f, "changed {u} {:.1}%", c.ratio * 100.0)?
                }
                _ => writeln!(f, "changed {u}")?,
            }
        }
        Ok(())
    }
}
