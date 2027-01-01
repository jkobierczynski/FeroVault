// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Cleanup: quotas, retention and the trash (DESIGN "Limits" and
//! "Cleanup").
//!
//! [`Store::cleanup_plan`] works out what would go, without changing
//! anything; [`Store::cleanup_apply`] removes exactly that. A plan is
//! worked out on a snapshot of the index, in this order:
//!
//! 1. Captures in the trash longer than the trash time.
//! 2. Retention, on every run: per page, `last` N, `changed-only` or
//!    `thinning` removes what the governing setting does not keep (the
//!    rule's, else the collection's; default keep all).
//! 3. Quotas: a scope (server, collection or rule) at or above
//!    [`CLEAN_AT`] of its quota is cleaned until it is below [`WARN_AT`].
//!    Removed first: the trash, then failed captures, then unchanged
//!    duplicates (same page document as the capture before), then the
//!    least recently viewed. Pinned captures, and the first and latest
//!    capture of each page, are never removed for a quota.
//!
//! A scope still at or above [`CLEAN_AT`] afterwards is full: its
//! recording pauses ([`Store::paused`]) until a later cleanup finds room.
//!
//! Space: a scope uses the stored bytes of every blob one of its captures
//! needs, each blob once. A removal frees the blobs no other capture
//! needs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use crate::{CaptureId, Error, Hash, Result, Store, index};

/// A quota warns from this share of it.
pub const WARN_AT: f64 = 0.80;
/// Cleanup starts at this share of a quota, and goes on until the scope
/// is below [`WARN_AT`].
pub const CLEAN_AT: f64 = 0.95;
/// Default days in the trash.
pub const TRASH_DAYS: u32 = 7;

const DAY_MS: i64 = 86_400_000;

/// What retention keeps of a page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Retention {
    /// Every capture.
    #[default]
    All,
    /// A capture whose page document differs from the capture before.
    ChangedOnly,
    /// The newest N.
    Last(u32),
    /// Fewer as they get older; steps youngest first.
    Thinning(Vec<ThinStep>),
}

/// A thinning step: captures younger than `within_ms` keep one per
/// `one_per_ms` (all without it). The last step has no `within_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThinStep {
    /// Age limit of the step, in ms.
    pub within_ms: Option<i64>,
    /// Keep one capture per this many ms.
    pub one_per_ms: Option<i64>,
}

/// A collection's or rule's settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    /// Bytes.
    pub quota: Option<u64>,
    /// Retention, if set here.
    pub retain: Option<Retention>,
}

/// What cleanup works to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The time the plan is for (ms since the epoch).
    pub now_ms: i64,
    /// Days a capture stays in the trash.
    pub trash_days: u32,
    /// The server quota, bytes.
    pub server_quota: Option<u64>,
    /// By collection name.
    pub collections: BTreeMap<String, Limits>,
    /// By rule name.
    pub rules: BTreeMap<String, Limits>,
}

impl Policy {
    /// No quotas, keep everything, trash for [`TRASH_DAYS`].
    pub fn new(now_ms: i64) -> Self {
        Self {
            now_ms,
            trash_days: TRASH_DAYS,
            server_quota: None,
            collections: BTreeMap::new(),
            rules: BTreeMap::new(),
        }
    }
}

/// Where a quota applies.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// The whole server.
    Server,
    /// One collection.
    Collection(String),
    /// One rule.
    Rule(String),
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Scope::Server => f.write_str("server"),
            Scope::Collection(c) => write!(f, "collection {c:?}"),
            Scope::Rule(r) => write!(f, "rule {r:?}"),
        }
    }
}

/// Why a capture goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// In the trash longer than the trash time.
    TrashExpired,
    /// Not kept by its retention setting.
    Retention,
    /// In the trash, removed early for a quota.
    Trash,
    /// A failed capture, for a quota.
    Failed,
    /// Same page document as the capture before, for a quota.
    Duplicate,
    /// Least recently viewed, for a quota.
    LeastViewed,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Reason::TrashExpired => "trash expired",
            Reason::Retention => "retention",
            Reason::Trash => "trash",
            Reason::Failed => "failed",
            Reason::Duplicate => "unchanged duplicate",
            Reason::LeastViewed => "least recently viewed",
        })
    }
}

/// One capture the plan removes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    /// The capture.
    pub capture: CaptureId,
    /// Its page.
    pub page_url: String,
    /// When it was taken.
    pub captured_at: i64,
    /// Why.
    pub reason: Reason,
    /// The quota it is removed for, if any.
    pub scope: Option<Scope>,
    /// Stored bytes freed by removing it, after the removals before it.
    pub frees: u64,
}

/// A quota's use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Usage {
    /// Where.
    pub scope: Scope,
    /// The quota, bytes.
    pub quota: u64,
    /// Used now.
    pub before: u64,
    /// Used after the plan.
    pub after: u64,
}

/// What a cleanup would do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// In the order they are removed.
    pub removals: Vec<Removal>,
    /// Stored bytes freed in all.
    pub freed: u64,
    /// Every scope with a quota.
    pub usage: Vec<Usage>,
    /// Scopes at or above [`WARN_AT`] after the plan.
    pub warn: Vec<Scope>,
    /// Scopes still at or above [`CLEAN_AT`] after the plan: nothing more
    /// may go, so their recording pauses.
    pub full: Vec<Scope>,
}

/// What applying a plan did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Removed, in order, with the stored bytes each released.
    pub removed: Vec<(CaptureId, u64)>,
    /// Captures of the plan that were already gone.
    pub missing: Vec<CaptureId>,
    /// Stored bytes released in all.
    pub freed: u64,
}

/// One capture, as cleanup sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Id.
    pub id: CaptureId,
    /// Page.
    pub page_url: String,
    /// Taken at (ms).
    pub captured_at: i64,
    /// Rule.
    pub rule: Option<String>,
    /// Collection.
    pub collection: Option<String>,
    /// Failed capture.
    pub failed: bool,
    /// The page document's body.
    pub doc: Option<Hash>,
    /// Pinned, itself or through its page.
    pub pinned: bool,
    /// In the trash since (ms).
    pub trashed_at: Option<i64>,
    /// Last viewed (ms).
    pub viewed_at: Option<i64>,
    /// The blobs it needs (indexes into [`Snapshot::sizes`]).
    pub blobs: Vec<u32>,
}

/// The index, as cleanup sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Every capture.
    pub entries: Vec<Entry>,
    /// Stored size per blob.
    pub sizes: Vec<u64>,
}

/// Which captures count towards which scopes with a quota, and their use.
struct Space<'a> {
    snap: &'a Snapshot,
    /// Captures needing each blob.
    global: Vec<u32>,
    /// Per scope: captures needing each blob (only blobs > 0), and use.
    scopes: BTreeMap<Scope, (HashMap<u32, u32>, u64, u64)>,
    live: Vec<bool>,
    freed: u64,
}

impl<'a> Space<'a> {
    fn new(snap: &'a Snapshot, p: &Policy) -> Self {
        let mut global = vec![0u32; snap.sizes.len()];
        let mut scopes: BTreeMap<Scope, (HashMap<u32, u32>, u64, u64)> = BTreeMap::new();
        if let Some(q) = p.server_quota {
            scopes.insert(Scope::Server, (HashMap::new(), 0, q));
        }
        for (n, l) in &p.collections {
            if let Some(q) = l.quota {
                scopes.insert(Scope::Collection(n.clone()), (HashMap::new(), 0, q));
            }
        }
        for (n, l) in &p.rules {
            if let Some(q) = l.quota {
                scopes.insert(Scope::Rule(n.clone()), (HashMap::new(), 0, q));
            }
        }
        let mut s = Self {
            snap,
            global: Vec::new(),
            scopes,
            live: vec![true; snap.entries.len()],
            freed: 0,
        };
        for (i, e) in snap.entries.iter().enumerate() {
            for &b in &e.blobs {
                global[b as usize] += 1;
            }
            for sc in s.scopes_of(i) {
                let (counts, used, _) = s.scopes.get_mut(&sc).expect("scope");
                for &b in &e.blobs {
                    let n = counts.entry(b).or_insert(0);
                    if *n == 0 {
                        *used += snap.sizes[b as usize];
                    }
                    *n += 1;
                }
            }
        }
        s.global = global;
        s
    }

    fn scopes_of(&self, i: usize) -> Vec<Scope> {
        let e = &self.snap.entries[i];
        let mut out = Vec::new();
        if self.scopes.contains_key(&Scope::Server) {
            out.push(Scope::Server);
        }
        if let Some(c) = &e.collection {
            let s = Scope::Collection(c.clone());
            if self.scopes.contains_key(&s) {
                out.push(s);
            }
        }
        if let Some(r) = &e.rule {
            let s = Scope::Rule(r.clone());
            if self.scopes.contains_key(&s) {
                out.push(s);
            }
        }
        out
    }

    fn used(&self, s: &Scope) -> u64 {
        self.scopes.get(s).map_or(0, |v| v.1)
    }

    /// Remove entry `i`; returns the bytes it frees.
    fn remove(&mut self, i: usize) -> u64 {
        debug_assert!(self.live[i]);
        self.live[i] = false;
        let e = &self.snap.entries[i];
        let mut frees = 0;
        for &b in &e.blobs {
            let g = &mut self.global[b as usize];
            *g -= 1;
            if *g == 0 {
                frees += self.snap.sizes[b as usize];
            }
        }
        for sc in self.scopes_of(i) {
            let (counts, used, _) = self.scopes.get_mut(&sc).expect("scope");
            for &b in &e.blobs {
                let n = counts.get_mut(&b).expect("counted");
                *n -= 1;
                if *n == 0 {
                    counts.remove(&b);
                    *used -= self.snap.sizes[b as usize];
                }
            }
        }
        self.freed += frees;
        frees
    }
}

/// The retention setting that governs an entry, and where it comes from.
fn governing<'p>(e: &Entry, p: &'p Policy) -> (Option<Scope>, Option<&'p Retention>) {
    if let Some(r) = &e.rule
        && let Some(ret) = p.rules.get(r).and_then(|l| l.retain.as_ref())
    {
        return (Some(Scope::Rule(r.clone())), Some(ret));
    }
    if let Some(c) = &e.collection
        && let Some(ret) = p.collections.get(c).and_then(|l| l.retain.as_ref())
    {
        return (Some(Scope::Collection(c.clone())), Some(ret));
    }
    (None, None)
}

/// A page, and the scope whose retention governs it.
type PageKey = (String, Option<Scope>);

/// Which of one page's captures (oldest first) retention keeps.
fn keeps(ret: &Retention, page: &[&Entry], now_ms: i64) -> Vec<bool> {
    match ret {
        Retention::All => vec![true; page.len()],
        Retention::Last(n) => {
            let n = *n as usize;
            let unpinned = page.iter().filter(|e| !e.pinned).count();
            let mut seen = 0;
            page.iter()
                .map(|e| {
                    if e.pinned {
                        return true;
                    }
                    seen += 1;
                    seen + n > unpinned
                })
                .collect()
        }
        Retention::ChangedOnly => {
            let mut prev: Option<Option<Hash>> = None;
            page.iter()
                .map(|e| {
                    let keep = match (&prev, e.doc) {
                        (None, _) | (_, None) => true,
                        (Some(p), Some(d)) => *p != Some(d),
                    };
                    prev = Some(e.doc);
                    keep || e.pinned
                })
                .collect()
        }
        Retention::Thinning(steps) => {
            let mut taken: HashSet<(usize, i64)> = HashSet::new();
            page.iter()
                .map(|e| {
                    let age = (now_ms - e.captured_at).max(0);
                    let si = steps
                        .iter()
                        .position(|s| s.within_ms.is_some_and(|w| age < w))
                        .unwrap_or(steps.len().saturating_sub(1));
                    let keep = match steps.get(si).and_then(|s| s.one_per_ms) {
                        None => true,
                        // The oldest of each period: stable as captures age.
                        Some(per) if per > 0 => taken.insert((si, e.captured_at.div_euclid(per))),
                        Some(_) => true,
                    };
                    keep || e.pinned
                })
                .collect()
        }
    }
}

/// Work out a cleanup on a snapshot. Pure: the same snapshot and policy
/// give the same plan.
pub fn plan(snap: &Snapshot, p: &Policy) -> Plan {
    let mut sp = Space::new(snap, p);
    let before: BTreeMap<Scope, u64> = sp.scopes.iter().map(|(s, v)| (s.clone(), v.1)).collect();
    let mut out = Plan::default();
    let push = |sp: &mut Space<'_>, out: &mut Plan, i: usize, reason, scope| {
        let e = &snap.entries[i];
        let frees = sp.remove(i);
        out.removals.push(Removal {
            capture: e.id,
            page_url: e.page_url.clone(),
            captured_at: e.captured_at,
            reason,
            scope,
            frees,
        });
    };
    // Oldest first, by time then id, everywhere below.
    let mut order: Vec<usize> = (0..snap.entries.len()).collect();
    order.sort_by_key(|&i| (snap.entries[i].captured_at, snap.entries[i].id));

    // 1. The trash past its time.
    let trash_ms = i64::from(p.trash_days) * DAY_MS;
    for &i in &order {
        let e = &snap.entries[i];
        if e.trashed_at.is_some_and(|t| t + trash_ms <= p.now_ms) && !e.pinned {
            push(&mut sp, &mut out, i, Reason::TrashExpired, None);
        }
    }

    // 2. Retention, per page and governing setting.
    let mut pages: BTreeMap<PageKey, (Option<&Retention>, Vec<usize>)> = BTreeMap::new();
    for &i in &order {
        let e = &snap.entries[i];
        if !sp.live[i] || e.trashed_at.is_some() {
            continue;
        }
        let (src, ret) = governing(e, p);
        pages
            .entry((e.page_url.clone(), src))
            .or_insert((ret, Vec::new()))
            .1
            .push(i);
    }
    for (ret, idx) in pages.values() {
        let Some(ret) = ret else { continue };
        let page: Vec<&Entry> = idx.iter().map(|&i| &snap.entries[i]).collect();
        for (k, keep) in keeps(ret, &page, p.now_ms).into_iter().enumerate() {
            if !keep {
                push(&mut sp, &mut out, idx[k], Reason::Retention, None);
            }
        }
    }

    // 3. Quotas. First and latest of each page, among what is left outside
    //    the trash, are kept; so are pinned captures.
    let mut first_last: HashSet<usize> = HashSet::new();
    let mut by_page: HashMap<&str, Vec<usize>> = HashMap::new();
    for &i in &order {
        if sp.live[i] && snap.entries[i].trashed_at.is_none() {
            by_page
                .entry(snap.entries[i].page_url.as_str())
                .or_default()
                .push(i);
        }
    }
    let mut duplicate: HashSet<usize> = HashSet::new();
    for idx in by_page.values() {
        first_last.insert(idx[0]);
        first_last.insert(*idx.last().expect("not empty"));
        for w in idx.windows(2) {
            let (a, b) = (&snap.entries[w[0]], &snap.entries[w[1]]);
            if a.doc.is_some() && a.doc == b.doc {
                duplicate.insert(w[1]);
            }
        }
    }
    let rank = |i: usize| -> Option<(Reason, i64)> {
        let e = &snap.entries[i];
        if e.pinned {
            return None;
        }
        if let Some(t) = e.trashed_at {
            return Some((Reason::Trash, t));
        }
        if first_last.contains(&i) {
            return None;
        }
        Some(if e.failed {
            (Reason::Failed, e.captured_at)
        } else if duplicate.contains(&i) {
            (Reason::Duplicate, e.captured_at)
        } else {
            (Reason::LeastViewed, e.viewed_at.unwrap_or(e.captured_at))
        })
    };
    let mut candidates: Vec<(Reason, i64, i64, usize)> = order
        .iter()
        .filter_map(|&i| rank(i).map(|(r, k)| (r, k, snap.entries[i].id, i)))
        .collect();
    candidates.sort();
    // Rules, then collections, then the server: the narrowest first.
    let mut scopes: Vec<Scope> = sp.scopes.keys().cloned().collect();
    scopes.sort_by_key(|s| match s {
        Scope::Rule(_) => 0,
        Scope::Collection(_) => 1,
        Scope::Server => 2,
    });
    for s in &scopes {
        let quota = sp.scopes[s].2;
        // Whether cleanup starts depends on the use before it: a scope
        // that was at 95% is cleaned to below 80%, even when a narrower
        // scope's cleanup already brought it down some.
        if (before[s] as f64) < CLEAN_AT * quota as f64 {
            continue;
        }
        let target = WARN_AT * quota as f64;
        for &(reason, _, _, i) in &candidates {
            if (sp.used(s) as f64) < target {
                break;
            }
            if sp.live[i] && sp.scopes_of(i).contains(s) {
                push(&mut sp, &mut out, i, reason, Some(s.clone()));
            }
        }
    }

    for (s, (_, used, quota)) in &sp.scopes {
        out.usage.push(Usage {
            scope: s.clone(),
            quota: *quota,
            before: before[s],
            after: *used,
        });
        if *used as f64 >= WARN_AT * *quota as f64 {
            out.warn.push(s.clone());
        }
        if *used as f64 >= CLEAN_AT * *quota as f64 {
            out.full.push(s.clone());
        }
    }
    out.freed = sp.freed;
    out
}

impl Store {
    /// The index as cleanup sees it.
    pub fn cleanup_snapshot(&self) -> Result<Snapshot> {
        let db = self.inner.db();
        let mut hashes: HashMap<Hash, u32> = HashMap::new();
        let mut sizes = Vec::new();
        {
            let mut st = db.prepare("SELECT hash, stored_len FROM blobs WHERE refcount > 0")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?;
            for row in rows {
                let (h, n) = row?;
                let h = Hash::from_slice(&h).ok_or_else(|| Error::Corrupt("blob hash".into()))?;
                hashes.insert(h, sizes.len() as u32);
                sizes.push(n.max(0) as u64);
            }
        }
        let mut entries = Vec::new();
        let mut pos: HashMap<CaptureId, usize> = HashMap::new();
        {
            let mut st = db.prepare(
                "SELECT c.id, c.page_url, c.captured_at, c.rule, c.collection, c.failed, c.doc,
                        coalesce(m.pinned, 0) != 0
                            OR c.page_url IN (SELECT page_url FROM page_pins),
                        m.trashed_at, m.viewed_at
                 FROM captures c LEFT JOIN marks m ON m.capture = c.id ORDER BY c.id",
            )?;
            let rows = st.query_map([], |r| {
                Ok(Entry {
                    id: r.get(0)?,
                    page_url: r.get(1)?,
                    captured_at: r.get(2)?,
                    rule: r.get(3)?,
                    collection: r.get(4)?,
                    failed: r.get(5)?,
                    doc: r
                        .get::<_, Option<Vec<u8>>>(6)?
                        .and_then(|b| Hash::from_slice(&b)),
                    pinned: r.get(7)?,
                    trashed_at: r.get(8)?,
                    viewed_at: r.get(9)?,
                    blobs: Vec::new(),
                })
            })?;
            for e in rows {
                let e = e?;
                pos.insert(e.id, entries.len());
                entries.push(e);
            }
        }
        let mut st = db.prepare("SELECT capture, hash FROM refs")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        for row in rows {
            let (c, h) = row?;
            let h = Hash::from_slice(&h).ok_or_else(|| Error::Corrupt("ref hash".into()))?;
            if let (Some(&i), Some(&b)) = (pos.get(&c), hashes.get(&h)) {
                entries[i].blobs.push(b);
            }
        }
        Ok(Snapshot { entries, sizes })
    }

    /// What a cleanup with this policy would remove. Changes nothing.
    pub fn cleanup_plan(&self, p: &Policy) -> Result<Plan> {
        Ok(plan(&self.cleanup_snapshot()?, p))
    }

    /// Remove exactly the plan's captures, in its order, and pause
    /// recording for the scopes the plan found full (resume the others).
    /// Pack space is reclaimed by [`Store::gc`].
    pub fn cleanup_apply(&self, plan: &Plan) -> Result<Applied> {
        let mut out = Applied::default();
        for r in &plan.removals {
            match self.delete(r.capture) {
                Ok(d) => {
                    out.freed += d.bytes_released;
                    out.removed.push((r.capture, d.bytes_released));
                }
                Err(Error::CaptureNotFound(_)) => out.missing.push(r.capture),
                Err(e) => return Err(e),
            }
        }
        self.set_paused(plan.full.clone());
        Ok(out)
    }

    /// Pause recording for these scopes (replacing the list). A commit in
    /// a paused scope fails with [`Error::Paused`].
    pub fn set_paused(&self, scopes: Vec<Scope>) {
        *self.inner.paused.lock().expect("paused lock") = scopes;
    }

    /// Scopes whose recording is paused.
    pub fn paused(&self) -> Vec<Scope> {
        self.inner.paused.lock().expect("paused lock").clone()
    }

    /// Fill in cleanup's columns for captures indexed before them.
    pub(crate) fn fill_meta(&self) -> Result<u64> {
        let todo = {
            let db = self.inner.db();
            index::without_meta(&db)?
        };
        for c in &todo {
            let m = self.manifest(c.id)?;
            index::set_meta(&self.inner.db(), c.id, &m)?;
        }
        Ok(todo.len() as u64)
    }
}

/// The paused scope a manifest would record into, if any.
pub(crate) fn paused_for(
    paused: &[Scope],
    rule: Option<&str>,
    collection: Option<&str>,
) -> Option<Scope> {
    paused
        .iter()
        .find(|s| match s {
            Scope::Server => true,
            Scope::Rule(r) => rule == Some(r.as_str()),
            Scope::Collection(c) => collection == Some(c.as_str()),
        })
        .cloned()
}
