// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Capture comparison, the five steps of DESIGN.md (Comparison), noise
//! suggestions, and comparisons on demand from the archive (two captures,
//! or a whole site at two moments).
//!
//! 1. **Conditional request**: [`conditional_headers`] makes
//!    `If-None-Match` and `If-Modified-Since` from the last response. A
//!    304 answer means unchanged, and nothing is downloaded.
//! 2. **Hash**: equal body hashes mean unchanged (the caller compares them).
//! 3. **Text**: [`Text::from_html`] keeps the readable words of a page,
//!    without scripts, styles and the rule's ignored regions, each with the
//!    region it is in. [`compare_text`] compares two texts word by word.
//!
//! 4. **Structure**: [`structure::Structure`] lists links, headings,
//!    forms, scripts and response headers; [`structure::compare_structure`]
//!    says which were added or removed.
//! 5. **Visual**: [`visual::compare_images`] finds the changed areas of two
//!    screenshots and [`visual::highlight`] marks them.
//!
//! [`site::compare_site`] compares two versions of a site page by page;
//! [`archive`] reads both sides from the store.
//!
//! [`Noise`] follows which regions change from check to check, and
//! suggests ignoring a region that changed in [`STREAK`] checks in a row.
//!
//! [`alert`] sends a significant change to its sinks.

pub mod alert;
pub mod archive;
mod noise;
pub mod site;
pub mod structure;
mod text;
pub mod visual;

pub use noise::{Noise, STREAK};
pub use text::{Text, TextError};

use std::collections::BTreeSet;
use std::fmt::Write;

use similar::{DiffOp, capture_diff_slices};

/// Which step found a page unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    /// The server answered 304 Not Modified.
    Conditional,
    /// The body hash is the same.
    Hash,
    /// The readable text is the same (outside ignored regions).
    Text,
}

impl Step {
    /// Lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Step::Conditional => "conditional",
            Step::Hash => "hash",
            Step::Text => "text",
        }
    }
}

/// One run of changed words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hunk {
    /// Words taken out.
    pub removed: String,
    /// Words put in.
    pub added: String,
    /// The region of the first changed word, if it has one.
    pub region: Option<String>,
}

/// What changed in the text.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    /// Changed words (removed plus added) over all words (old plus new).
    pub ratio: f64,
    /// Words removed plus words added.
    pub words: usize,
    /// Words in both texts together.
    pub total: usize,
    /// The changed runs, in page order.
    pub hunks: Vec<Hunk>,
    /// Regions with changed words (id or class selectors, or `time`).
    pub regions: BTreeSet<String>,
    /// At or above the rule's `alert_at`.
    pub significant: bool,
}

/// The result of a comparison.
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// No change, found by this step.
    Unchanged(Step),
    /// The text changed.
    Changed(Change),
}

impl Verdict {
    /// Whether anything changed.
    pub fn changed(&self) -> bool {
        matches!(self, Verdict::Changed(_))
    }
}

/// Request headers for step 1, from the last response's `ETag` and
/// `Last-Modified`.
pub fn conditional_headers(
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut h = Vec::new();
    if let Some(e) = etag.map(str::trim).filter(|e| !e.is_empty()) {
        h.push(("if-none-match", e.to_owned()));
    }
    if let Some(l) = last_modified.map(str::trim).filter(|l| !l.is_empty()) {
        h.push(("if-modified-since", l.to_owned()));
    }
    h
}

/// Step 3: compare two texts word by word. `alert_at` is a fraction (0.2
/// for 20%); without it no change is significant.
pub fn compare_text(old: &Text, new: &Text, alert_at: Option<f64>) -> Verdict {
    if old.words() == new.words() {
        return Verdict::Unchanged(Step::Text);
    }
    let ops = capture_diff_slices(similar::Algorithm::Myers, old.words(), new.words());
    let mut hunks: Vec<Hunk> = Vec::new();
    let mut regions = BTreeSet::new();
    let mut words = 0;
    for op in ops {
        let (del, ins) = match op {
            DiffOp::Equal { .. } => continue,
            DiffOp::Delete {
                old_index, old_len, ..
            } => (old_index..old_index + old_len, 0..0),
            DiffOp::Insert {
                new_index, new_len, ..
            } => (0..0, new_index..new_index + new_len),
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => (
                old_index..old_index + old_len,
                new_index..new_index + new_len,
            ),
        };
        words += del.len() + ins.len();
        for i in del.clone() {
            if let Some(r) = old.region(i) {
                regions.insert(r.to_owned());
            }
        }
        for i in ins.clone() {
            if let Some(r) = new.region(i) {
                regions.insert(r.to_owned());
            }
        }
        let region = ins
            .clone()
            .find_map(|i| new.region(i))
            .or_else(|| del.clone().find_map(|i| old.region(i)))
            .map(str::to_owned);
        hunks.push(Hunk {
            removed: old.words()[del].join(" "),
            added: new.words()[ins].join(" "),
            region,
        });
    }
    let total = old.words().len() + new.words().len();
    let ratio = words as f64 / total.max(1) as f64;
    Verdict::Changed(Change {
        ratio,
        words,
        total,
        hunks,
        regions,
        significant: alert_at.is_some_and(|a| ratio >= a),
    })
}

impl std::fmt::Display for Verdict {
    /// A short, stable text form, used by the fixture tests and in alerts.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::Unchanged(s) => writeln!(f, "unchanged ({})", s.as_str()),
            Verdict::Changed(c) => {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "changed {:.1}% ({} of {} words){}",
                    c.ratio * 100.0,
                    c.words,
                    c.total,
                    if c.significant { ", significant" } else { "" }
                );
                for h in &c.hunks {
                    let _ = writeln!(out, "@ {}", h.region.as_deref().unwrap_or("-"));
                    if !h.removed.is_empty() {
                        let _ = writeln!(out, "- {}", h.removed);
                    }
                    if !h.added.is_empty() {
                        let _ = writeln!(out, "+ {}", h.added);
                    }
                }
                if !c.regions.is_empty() {
                    let r: Vec<&str> = c.regions.iter().map(String::as_str).collect();
                    let _ = writeln!(out, "regions: {}", r.join(" "));
                }
                f.write_str(&out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditional() {
        assert_eq!(
            conditional_headers(Some("\"v1\""), Some("Thu, 01 Jan 2026 00:00:00 GMT")),
            vec![
                ("if-none-match", "\"v1\"".to_owned()),
                (
                    "if-modified-since",
                    "Thu, 01 Jan 2026 00:00:00 GMT".to_owned()
                )
            ]
        );
        assert!(conditional_headers(None, Some(" ")).is_empty());
    }
}
