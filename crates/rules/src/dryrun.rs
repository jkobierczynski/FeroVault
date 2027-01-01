// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Dry runs: what a rule would do, before it is saved.
//!
//! [`dry_run`] lists the URLs already seen that the rule's include
//! patterns cover, with the rule that decides each one (a higher rule may
//! win) and what happens to it. With a [`Sampler`] it also fetches a small
//! sample, starting at the rule's start URLs, and estimates the size of a
//! full run. The crawler (step 2b) provides the real sampler; tests use a
//! fake site.

use std::collections::{BTreeMap, HashSet, VecDeque};

use ferovault_urlnorm::{CanonicalUrl, ParamLists, canonical};

use crate::criteria::{Facts, Page, Role, Verdict};
use crate::{Decision, RuleId, RuleSet};

/// A URL already seen, for example from the archive.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    /// The URL.
    pub url: String,
    /// HTTP status.
    pub status: u16,
    /// The `Content-Type` header.
    pub content_type: Option<String>,
    /// Body length.
    pub size: Option<u64>,
}

/// What would happen to a URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Archived by the rule tested.
    Archived,
    /// Archived by the rule tested, without the body (above `max_size`).
    ArchivedWithoutBody(String),
    /// Matched, but a criterion says no.
    Rejected {
        /// The criterion.
        criterion: &'static str,
        /// Why.
        detail: String,
    },
    /// Excluded by the deciding rule.
    Excluded(String),
    /// On the never-archive list.
    NeverArchive(String),
    /// A higher rule decides and archives it.
    OtherRule,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::Archived => write!(f, "archived"),
            Outcome::ArchivedWithoutBody(why) => write!(f, "archived without body: {why}"),
            Outcome::Rejected { criterion, detail } => {
                write!(f, "not kept ({criterion}): {detail}")
            }
            Outcome::Excluded(p) => write!(f, "excluded by {p:?}"),
            Outcome::NeverArchive(p) => write!(f, "never archived ({p:?})"),
            Outcome::OtherRule => write!(f, "archived by a higher rule"),
        }
    }
}

/// One URL in a dry run.
#[derive(Clone, Debug)]
pub struct Row {
    /// The URL.
    pub url: String,
    /// The rule that decides it, by name. None: the never-archive list.
    pub deciding_rule: Option<String>,
    /// What happens.
    pub outcome: Outcome,
    /// Size, if known.
    pub size: Option<u64>,
}

/// The sample crawl of a dry run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// Pages fetched.
    pub fetched: usize,
    /// Of those, kept by the criteria.
    pub kept: usize,
    /// Bytes kept.
    pub kept_bytes: u64,
    /// Distinct URLs found that the rule would archive.
    pub found: usize,
    /// Pages a full run would fetch: `max_pages`, or what was found.
    pub estimated_pages: u64,
    /// Rough size of a full run: bytes kept per fetched page, times
    /// `estimated_pages`.
    pub estimated_bytes: u64,
}

/// The result of a dry run.
#[derive(Clone, Debug)]
pub struct DryRun {
    /// The rule tested.
    pub rule: String,
    /// The URLs already seen that its include patterns cover, sorted.
    pub rows: Vec<Row>,
    /// Rows the rule archives.
    pub archived: usize,
    /// Their known size.
    pub archived_bytes: u64,
    /// The sample crawl, if a sampler was given.
    pub sample: Option<Sample>,
}

/// A fetched page or file, for the sample crawl.
#[derive(Clone, Debug, Default)]
pub struct Sampled {
    /// HTTP status.
    pub status: u16,
    /// The `Content-Type` header.
    pub content_type: Option<String>,
    /// The `Content-Language` header.
    pub content_language: Option<String>,
    /// The `Last-Modified` header.
    pub last_modified: Option<String>,
    /// Body length.
    pub size: u64,
    /// The decoded HTML, for a page.
    pub html: Option<String>,
    /// Absolute links found on it.
    pub links: Vec<String>,
}

/// Fetches pages for a sample crawl.
pub trait Sampler {
    /// Fetch a URL; None if it cannot be fetched.
    fn fetch(&mut self, url: &str) -> Option<Sampled>;
}

fn norm(url: &str) -> Option<CanonicalUrl> {
    canonical(url)
        .ok()
        .map(|u| u.normalised(&ParamLists::default()))
}

/// Dry-run the rule named `rule` within `set`. `seen` is the URLs already
/// known; `sample` is a sampler and how many pages it may fetch.
pub fn dry_run(
    set: &RuleSet,
    rule: &str,
    seen: impl IntoIterator<Item = Seen>,
    sample: Option<(&mut dyn Sampler, usize)>,
) -> Result<DryRun, String> {
    let id = set
        .find(rule)
        .ok_or_else(|| format!("no rule named {rule:?}"))?;
    let target = &set.rules[id.0];
    let mut by_url: BTreeMap<String, Seen> = BTreeMap::new();
    for s in seen {
        if let Some(n) = norm(&s.url)
            && target.include.iter().any(|p| p.matches(&n))
        {
            by_url.insert(n.as_str().to_owned(), s);
        }
    }
    let mut rows = Vec::new();
    let (mut archived, mut archived_bytes) = (0, 0);
    for (url, s) in by_url {
        let n = norm(&url).expect("normalised before");
        let decision = set.decide_normalised(&n);
        let outcome = match &decision {
            Decision::NeverArchive { pattern } => Outcome::NeverArchive(pattern.clone()),
            Decision::Excluded { pattern, .. } => Outcome::Excluded(pattern.clone()),
            Decision::Archive(r) if *r != id => Outcome::OtherRule,
            Decision::Archive(r) => {
                let facts = Facts {
                    status: s.status,
                    content_type: s.content_type.as_deref(),
                    size: s.size,
                    ..Facts::default()
                };
                match set.check(*r, &facts, Role::Main) {
                    Verdict::Keep => Outcome::Archived,
                    Verdict::KeepWithoutBody(why) => Outcome::ArchivedWithoutBody(why),
                    Verdict::Reject { criterion, detail } => {
                        Outcome::Rejected { criterion, detail }
                    }
                }
            }
            Decision::NoRule => unreachable!("the tested rule's include matched"),
        };
        if matches!(outcome, Outcome::Archived | Outcome::ArchivedWithoutBody(_)) {
            archived += 1;
            if matches!(outcome, Outcome::Archived) {
                archived_bytes += s.size.unwrap_or(0);
            }
        }
        rows.push(Row {
            url,
            deciding_rule: decision.rule().map(|r| set.rule(r).name.clone()),
            outcome,
            size: s.size,
        });
    }
    let sample = sample.map(|(sampler, budget)| {
        let mut starts: Vec<String> = set
            .rule(id)
            .crawl
            .as_ref()
            .map(|c| c.start.clone())
            .unwrap_or_default();
        // Include patterns that are plain URLs are start points too.
        for p in &set.rule(id).include {
            if !p.contains('*') && !p.starts_with("re:") && p.contains("://") {
                starts.push(p.clone());
            }
        }
        // And pages already seen that the rule archives.
        starts.extend(
            rows.iter()
                .filter(|r| r.outcome == Outcome::Archived)
                .map(|r| r.url.clone()),
        );
        sample_crawl(set, id, &starts, sampler, budget)
    });
    Ok(DryRun {
        rule: rule.to_owned(),
        rows,
        archived,
        archived_bytes,
        sample,
    })
}

fn sample_crawl(
    set: &RuleSet,
    id: RuleId,
    starts: &[String],
    s: &mut dyn Sampler,
    budget: usize,
) -> Sample {
    let spec = set.rule(id);
    let max_depth = spec
        .crawl
        .as_ref()
        .and_then(|c| c.depth)
        .unwrap_or(crate::schema::DEFAULT_DEPTH);
    let mut queue = VecDeque::new();
    let mut found = HashSet::new();
    for u in starts {
        if let Some(n) = norm(u)
            && set.decide_normalised(&n) == Decision::Archive(id)
            && found.insert(n.as_str().to_owned())
        {
            queue.push_back((u.clone(), 0u32));
        }
    }
    let mut out = Sample::default();
    while let Some((url, depth)) = queue.pop_front() {
        if out.fetched >= budget {
            break;
        }
        let Some(got) = s.fetch(&url) else {
            continue;
        };
        out.fetched += 1;
        let facts = Facts {
            status: got.status,
            content_type: got.content_type.as_deref(),
            size: Some(got.size),
            last_modified: got.last_modified.as_deref(),
            depth: Some(depth),
            page: got.html.as_deref().map(|html| Page {
                html,
                content_language: got.content_language.as_deref(),
            }),
        };
        if matches!(set.check(id, &facts, Role::Main), Verdict::Keep) {
            out.kept += 1;
            out.kept_bytes += got.size;
        }
        if depth < max_depth {
            for l in got.links {
                if let Some(n) = norm(&l)
                    && set.decide_normalised(&n) == Decision::Archive(id)
                    && found.insert(n.as_str().to_owned())
                {
                    queue.push_back((l, depth + 1));
                }
            }
        }
    }
    out.found = found.len();
    out.estimated_pages = spec
        .crawl
        .as_ref()
        .and_then(|c| c.max_pages)
        .unwrap_or(out.found as u64);
    if out.fetched > 0 {
        out.estimated_bytes = out.kept_bytes / out.fetched as u64 * out.estimated_pages;
    }
    out
}
