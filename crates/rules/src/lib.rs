// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Archive rules: the TOML schema, precedence, criteria, retention, quotas,
//! per-site replay settings and dry runs (DESIGN.md, Archive rules).
//!
//! # Precedence
//!
//! 1. The global `never_archive` list always wins.
//! 2. Rules are asked from the top. The first enabled rule with an
//!    `include` pattern that matches the URL decides.
//! 3. If that rule's `exclude` also matches, the URL is not archived, and
//!    lower rules are not asked: an exclude beats an include.
//!
//! The deciding rule's criteria then decide which responses are kept
//! ([`RuleSet::check`]). Matching runs on the normalised URL (see the
//! `urlnorm` crate).
//!
//! The `crawl`, `compare` and `retain` sections and the quotas are checked
//! when the file is loaded; they are used by the crawler, comparison and
//! cleanup steps.

mod criteria;
mod dryrun;
pub mod schema;
pub mod units;

use std::fmt;
use std::path::Path;

use ferovault_urlnorm::{CanonicalUrl, ParamLists, Pattern, canonical};
use scraper::Selector;

pub use criteria::{Facts, Page, Role, Verdict};
pub use dryrun::{DryRun, Outcome, Row, Sample, Sampled, Sampler, Seen, dry_run};
pub use schema::{
    Collection, Compare, Crawl, Criteria, Engine, Keep, Replay, Retain, RuleSpec, RulesFile,
    ThinStep,
};

/// Index of a rule in its [`RuleSet`], top first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(pub usize);

/// What the rules say about a URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Archive it under this rule.
    Archive(RuleId),
    /// The deciding rule excludes it.
    Excluded {
        /// The rule.
        rule: RuleId,
        /// Its exclude pattern that matched.
        pattern: String,
    },
    /// The global never-archive list.
    NeverArchive {
        /// The pattern that matched.
        pattern: String,
    },
    /// No rule covers it.
    NoRule,
}

impl Decision {
    /// The deciding rule, if a rule decided.
    pub fn rule(&self) -> Option<RuleId> {
        match self {
            Decision::Archive(r) | Decision::Excluded { rule: r, .. } => Some(*r),
            _ => None,
        }
    }
}

/// One problem in a rule file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// Where: `rule "Name": include[0]`, `never_archive[2]`, ...
    pub at: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.at, self.message)
    }
}

/// A rule file that cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Reading the file.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// Not valid TOML, or keys and types that do not fit the schema.
    #[error("{0}")]
    Syntax(String),
    /// Valid TOML with values that cannot be used; all are listed.
    #[error("{} problem(s) in the rules:\n{}", .0.len(), .0.iter().map(|p| format!("  {p}")).collect::<Vec<_>>().join("\n"))]
    Invalid(Vec<Problem>),
}

struct Compiled {
    include: Vec<Pattern>,
    exclude: Vec<Pattern>,
    criteria: criteria::Compiled,
}

/// A loaded, checked rule file.
pub struct RuleSet {
    file: RulesFile,
    never: Vec<Pattern>,
    rules: Vec<Compiled>,
}

impl fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSet")
            .field(
                "rules",
                &self.file.rules.iter().map(|r| &r.name).collect::<Vec<_>>(),
            )
            .field("never_archive", &self.file.never_archive)
            .finish()
    }
}

impl Default for RuleSet {
    fn default() -> Self {
        Self::empty()
    }
}

struct Problems(Vec<Problem>);

impl Problems {
    fn add(&mut self, at: impl Into<String>, message: impl Into<String>) {
        self.0.push(Problem {
            at: at.into(),
            message: message.into(),
        });
    }

    fn patterns(&mut self, at: &str, list: &[String]) -> Vec<Pattern> {
        let mut out = Vec::new();
        for (i, s) in list.iter().enumerate() {
            match Pattern::parse(s) {
                Ok(p) => out.push(p),
                Err(e) => self.add(format!("{at}[{i}]"), format!("{s:?}: {e}")),
            }
        }
        out
    }
}

impl RuleSet {
    /// No rules: nothing is archived.
    pub fn empty() -> Self {
        Self {
            file: RulesFile::default(),
            never: Vec::new(),
            rules: Vec::new(),
        }
    }

    /// Read and check a rule file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    /// Parse and check rule file text.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let file: RulesFile = toml::from_str(text).map_err(|e| Error::Syntax(e.to_string()))?;
        Self::from_file(file)
    }

    /// Check a rule file already read.
    pub fn from_file(file: RulesFile) -> Result<Self, Error> {
        let mut p = Problems(Vec::new());
        let never = p.patterns("never_archive", &file.never_archive);
        let mut names = std::collections::HashSet::new();
        for (i, c) in file.collections.iter().enumerate() {
            let at = format!("collection {:?}", c.name);
            if c.name.trim().is_empty() {
                p.add(format!("collection[{i}]"), "the name is empty");
            } else if !names.insert(c.name.as_str()) {
                p.add(&at, "the name is used twice");
            }
            if let Some(r) = &c.retain {
                check_retain(&at, r, &mut p);
            }
        }
        let mut rules = Vec::new();
        let mut rule_names = std::collections::HashSet::new();
        for (i, r) in file.rules.iter().enumerate() {
            let at = if r.name.trim().is_empty() {
                p.add(format!("rule[{i}]"), "the name is empty");
                format!("rule[{i}]")
            } else {
                format!("rule {:?}", r.name)
            };
            if !r.name.trim().is_empty() && !rule_names.insert(r.name.as_str()) {
                p.add(&at, "the name is used twice");
            }
            if r.include.is_empty() {
                p.add(format!("{at}: include"), "needs at least one pattern");
            }
            let include = p.patterns(&format!("{at}: include"), &r.include);
            let exclude = p.patterns(&format!("{at}: exclude"), &r.exclude);
            let c = &r.criteria;
            for (j, t) in c.content_type.iter().enumerate() {
                if !is_media_range(t) {
                    p.add(
                        format!("{at}: criteria.content_type[{j}]"),
                        format!("{t:?} is not a media type such as \"text/html\" or \"image/*\""),
                    );
                }
            }
            for (j, s) in c.status.iter().enumerate() {
                if !(100..=599).contains(s) {
                    p.add(
                        format!("{at}: criteria.status[{j}]"),
                        format!("{s} is not an HTTP status"),
                    );
                }
            }
            for (j, l) in c.language.iter().enumerate() {
                if !is_language_tag(l) {
                    p.add(
                        format!("{at}: criteria.language[{j}]"),
                        format!("{l:?} is not a language tag such as \"en\" or \"pt-BR\""),
                    );
                }
            }
            if c.text_any.iter().any(|t| t.is_empty()) {
                p.add(
                    format!("{at}: criteria.text_any"),
                    "an empty text matches every page",
                );
            }
            if let (Some(min), Some(max)) = (c.min_size, c.max_size)
                && min > max
            {
                p.add(format!("{at}: criteria"), "min_size is above max_size");
            }
            let selector = match &c.selector {
                Some(s) => match Selector::parse(s) {
                    Ok(sel) => Some(sel),
                    Err(e) => {
                        p.add(format!("{at}: criteria.selector"), format!("{s:?}: {e}"));
                        None
                    }
                },
                None => None,
            };
            let modified_after = match &c.modified_after {
                Some(d) => {
                    let ms = datetime_ms(d);
                    if ms.is_none() {
                        p.add(
                            format!("{at}: criteria.modified_after"),
                            format!("{d} needs at least a date"),
                        );
                    }
                    ms
                }
                None => None,
            };
            if let Some(cr) = &r.crawl {
                for (j, s) in cr.start.iter().enumerate() {
                    match canonical(s) {
                        Ok(u) => {
                            let n = u.normalised(&ParamLists::default());
                            if !include.is_empty() && !include.iter().any(|pat| pat.matches(&n)) {
                                p.add(
                                    format!("{at}: crawl.start[{j}]"),
                                    format!("{s:?} is not covered by the rule's include patterns"),
                                );
                            }
                        }
                        Err(e) => p.add(format!("{at}: crawl.start[{j}]"), format!("{s:?}: {e}")),
                    }
                }
                if cr.max_pages == Some(0) {
                    p.add(format!("{at}: crawl.max_pages"), "must be above zero");
                }
                if let Some(c) = &cr.consent_cookie {
                    let ok = c.split_once('=').is_some_and(|(n, v)| {
                        let n = n.trim();
                        !n.is_empty()
                            && n.chars().all(|ch| {
                                ch.is_ascii_graphic() && !"()<>@,;:\\\"/[]?={}".contains(ch)
                            })
                            && !v.contains(';')
                            && !v.chars().any(|ch| ch.is_control())
                    });
                    if !ok {
                        p.add(
                            format!("{at}: crawl.consent_cookie"),
                            format!("{c:?} is not one cookie such as \"consent=yes\""),
                        );
                    }
                }
                let adaptive = cr.schedule.as_ref().is_some_and(|s| s.is_adaptive());
                if !adaptive && (cr.interval_min.is_some() || cr.interval_max.is_some()) {
                    p.add(
                        format!("{at}: crawl"),
                        "interval_min and interval_max are only used with schedule = \"adaptive\"",
                    );
                }
                let min = cr
                    .interval_min
                    .map_or(schema::DEFAULT_INTERVAL_MIN, |s| s.0);
                let max = cr
                    .interval_max
                    .map_or(schema::DEFAULT_INTERVAL_MAX, |s| s.0);
                if adaptive && min > max {
                    p.add(format!("{at}: crawl"), "interval_min is above interval_max");
                }
                if let Some(s) = &cr.consent_click
                    && let Err(e) = Selector::parse(s)
                {
                    p.add(format!("{at}: crawl.consent_click"), format!("{s:?}: {e}"));
                }
                if cr.screenshots && cr.engine != Engine::Chromium {
                    p.add(
                        format!("{at}: crawl.screenshots"),
                        "screenshots need engine = \"chromium\"",
                    );
                }
            }
            if let Some(cmp) = &r.compare {
                for (j, s) in cmp.ignore.iter().enumerate() {
                    if let Err(e) = Selector::parse(s) {
                        p.add(format!("{at}: compare.ignore[{j}]"), format!("{s:?}: {e}"));
                    }
                }
                if cmp.visual
                    && r.crawl
                        .as_ref()
                        .is_none_or(|c| c.engine != Engine::Chromium)
                {
                    p.add(
                        format!("{at}: compare.visual"),
                        "screenshots need [rule.crawl] with engine = \"chromium\"",
                    );
                }
            }
            if let Some(rt) = &r.retain {
                check_retain(&at, rt, &mut p);
            }
            rules.push(Compiled {
                include,
                exclude,
                criteria: criteria::Compiled {
                    spec: c.clone(),
                    selector,
                    modified_after,
                },
            });
        }
        if !p.0.is_empty() {
            return Err(Error::Invalid(p.0));
        }
        Ok(Self { file, never, rules })
    }

    /// The file as loaded.
    pub fn file(&self) -> &RulesFile {
        &self.file
    }

    /// A rule's settings.
    pub fn rule(&self, id: RuleId) -> &RuleSpec {
        &self.file.rules[id.0]
    }

    /// A rule by name.
    pub fn find(&self, name: &str) -> Option<RuleId> {
        self.file
            .rules
            .iter()
            .position(|r| r.name == name)
            .map(RuleId)
    }

    /// The rules, top first.
    pub fn rules(&self) -> impl Iterator<Item = (RuleId, &RuleSpec)> {
        self.file
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| (RuleId(i), r))
    }

    /// Decide for a URL that is already normalised.
    pub fn decide_normalised(&self, url: &CanonicalUrl) -> Decision {
        if let Some(p) = self.never.iter().find(|p| p.matches(url)) {
            return Decision::NeverArchive {
                pattern: p.as_str().to_owned(),
            };
        }
        for (i, r) in self.rules.iter().enumerate() {
            if !self.file.rules[i].enabled || !r.include.iter().any(|p| p.matches(url)) {
                continue;
            }
            if let Some(p) = r.exclude.iter().find(|p| p.matches(url)) {
                return Decision::Excluded {
                    rule: RuleId(i),
                    pattern: p.as_str().to_owned(),
                };
            }
            return Decision::Archive(RuleId(i));
        }
        Decision::NoRule
    }

    /// Decide for a canonical URL, normalised with the default parameter
    /// lists.
    pub fn decide(&self, url: &CanonicalUrl) -> Decision {
        self.decide_normalised(&url.normalised(&ParamLists::default()))
    }

    /// Whether any enabled rule could archive a URL on `site`'s host
    /// (`site` is a URL on it). Used to choose which hosts to decrypt.
    pub fn may_archive_site(&self, site: &CanonicalUrl) -> bool {
        self.rules.iter().enumerate().any(|(i, r)| {
            self.file.rules[i].enabled && r.include.iter().any(|p| p.may_match_site(site))
        })
    }

    /// Check a response against the deciding rule's criteria.
    pub fn check(&self, rule: RuleId, facts: &Facts<'_>, role: Role) -> Verdict {
        self.rules[rule.0].criteria.check(facts, role)
    }

    /// The replay settings for a normalised URL: those of the rule that
    /// archives it, if that rule has any.
    pub fn replay_for(&self, url: &CanonicalUrl) -> Option<(RuleId, &Replay)> {
        match self.decide_normalised(url) {
            Decision::Archive(id) => self.file.rules[id.0].replay.as_ref().map(|r| (id, r)),
            _ => None,
        }
    }

    /// The collection a rule's captures go to.
    pub fn collection(&self, rule: RuleId) -> Option<&str> {
        self.file.rules[rule.0].collection.as_deref()
    }
}

/// `type/subtype`, `type/*` or `*/*`.
fn is_media_range(t: &str) -> bool {
    let tok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "+-.!#$&^_".contains(ch))
    };
    match t.split_once('/') {
        Some(("*", "*")) => true,
        Some((a, "*")) => tok(a),
        Some((a, b)) => tok(a) && tok(b),
        None => false,
    }
}

/// A BCP 47 style tag: letters first, then alphanumeric subtags of 1 to 8.
fn is_language_tag(l: &str) -> bool {
    let mut parts = l.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    (2..=8).contains(&first.len())
        && first.chars().all(|c| c.is_ascii_alphabetic())
        && parts.all(|p| (1..=8).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric()))
}

fn check_retain(at: &str, r: &Retain, p: &mut Problems) {
    match (r.keep, r.last) {
        (Keep::Last, None | Some(0)) => p.add(
            format!("{at}: retain.last"),
            "keep = \"last\" needs last = N (above zero)",
        ),
        (Keep::Last, Some(_)) | (_, None) => {}
        (_, Some(_)) => p.add(
            format!("{at}: retain.last"),
            "only used with keep = \"last\"",
        ),
    }
    if r.keep != Keep::Thinning && !r.thinning.is_empty() {
        p.add(
            format!("{at}: retain.thinning"),
            "only used with keep = \"thinning\"",
        );
    }
    let steps = &r.thinning;
    for (i, s) in steps.iter().enumerate() {
        let last = i + 1 == steps.len();
        match (s.within, last) {
            (Some(_), true) => p.add(
                format!("{at}: retain.thinning[{i}]"),
                "the last step must not have `within`; it covers everything older",
            ),
            (None, false) => p.add(
                format!("{at}: retain.thinning[{i}]"),
                "only the last step may leave out `within`",
            ),
            _ => {}
        }
        if i > 0
            && let (Some(a), Some(b)) = (steps[i - 1].within, s.within)
            && b <= a
        {
            p.add(
                format!("{at}: retain.thinning[{i}]"),
                "`within` must grow from step to step",
            );
        }
    }
}

/// A TOML date or date-time as milliseconds since the epoch (UTC when no
/// offset is given).
fn datetime_ms(d: &toml::value::Datetime) -> Option<i64> {
    let date = d.date?;
    let month = time::Month::try_from(date.month).ok()?;
    let day = time::Date::from_calendar_date(i32::from(date.year), month, date.day).ok()?;
    let t = match d.time {
        Some(t) => time::Time::from_hms_nano(
            t.hour,
            t.minute,
            t.second.unwrap_or(0),
            t.nanosecond.unwrap_or(0),
        )
        .ok()?,
        None => time::Time::MIDNIGHT,
    };
    let offset = match d.offset {
        Some(toml::value::Offset::Custom { minutes }) => {
            time::UtcOffset::from_whole_seconds(i32::from(minutes) * 60).ok()?
        }
        _ => time::UtcOffset::UTC,
    };
    let dt = time::PrimitiveDateTime::new(day, t).assume_offset(offset);
    Some((dt.unix_timestamp_nanos() / 1_000_000) as i64)
}
