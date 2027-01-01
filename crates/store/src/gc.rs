// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Garbage collection and compaction.
//!
//! Mark: a blob is live if a capture refers to it (refcount above zero) or
//! an open batch has pinned it. Sweep:
//!
//! 1. Index rows of blobs that are not live are removed; loose files go at
//!    once, packed entries become dead space.
//! 2. Loose files the index does not know (left by a crash) are removed.
//! 3. Packs with enough dead space are rewritten: live entries are copied
//!    to the active pack and synced, the index is pointed at the copies,
//!    and only then is the old pack removed.
//! 4. The capture log is rewritten when it holds many records of deleted
//!    captures.
//!
//! The whole run holds the index lock, so captures cannot be committed or
//! deleted meanwhile. Batches can still add blobs; packs they write to are
//! left alone.

use std::fs;

use crate::files::{self, Location};
use crate::log::{self, Log};
use crate::{FailPoint, Result, Store, codec, index};

/// When [`Store::gc`] rewrites packs and the capture log.
#[derive(Clone, Debug)]
pub struct GcOptions {
    /// Rewrite a pack when at least this fraction of it is dead (0.0 to
    /// 1.0). A pack with no dead bytes is never rewritten.
    pub repack_min_dead: f64,
    /// Rewrite the capture log when it holds at least this many records of
    /// deleted captures.
    pub log_min_dead: u64,
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            repack_min_dead: 0.5,
            log_min_dead: 1024,
        }
    }
}

impl GcOptions {
    /// Reclaim everything that can be reclaimed.
    pub fn thorough() -> Self {
        Self {
            repack_min_dead: 0.0,
            log_min_dead: 1,
        }
    }
}

/// What [`Store::gc`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Index rows of unused blobs removed.
    pub rows_removed: u64,
    /// Loose files removed, used by nothing.
    pub loose_removed: u64,
    /// Their size.
    pub loose_bytes: u64,
    /// Packs rewritten or removed.
    pub packs_compacted: u64,
    /// Pack bytes given back: dead entries and the old packs' headers.
    pub pack_bytes: u64,
    /// Whether the capture log was rewritten.
    pub log_rewritten: bool,
    /// Blobs that could not be copied because they are damaged. Their pack
    /// is left as it is.
    pub problems: Vec<String>,
}

impl Store {
    /// Remove unused blobs and reclaim dead pack space.
    pub fn gc(&self, opts: &GcOptions) -> Result<GcReport> {
        let inner = &*self.inner;
        let fail = &inner.fail;
        fail.check(FailPoint::Poisoned)?;
        let mut r = GcReport::default();
        let mut db = inner.db();

        // 1. Unused rows.
        let dead: Vec<_> = {
            let pins = inner.pins.lock().expect("pins lock");
            index::unreferenced(&db)?
                .into_iter()
                .filter(|b| !pins.contains_key(&b.hash))
                .collect()
        };
        if !dead.is_empty() {
            let tx = db.transaction()?;
            for b in &dead {
                index::forget_blob(&tx, &b.hash)?;
            }
            fail.check(FailPoint::GcBeforeCommit)?;
            tx.commit()?;
            fail.check(FailPoint::GcAfterCommit)?;
            r.rows_removed = dead.len() as u64;
        }

        // 2. Loose files nothing points at. A batch writing one has pinned
        // it; a batch that pins later waits for the index lock before it
        // decides to write.
        {
            let pins = inner.pins.lock().expect("pins lock");
            for h in files::list_loose(&inner.root)? {
                if pins.contains_key(&h) || index::has_loose(&db, &h)? {
                    continue;
                }
                let p = files::loose_path(&inner.root, &h);
                let len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                if fs::remove_file(&p).is_ok() {
                    r.loose_removed += 1;
                    r.loose_bytes += len;
                }
            }
        }

        // 3. Packs.
        let header = files::PACK_MAGIC.len() as u64;
        let mut w = inner.pack.lock().expect("pack lock");
        // Copying into the active pack can make it count dead space (an
        // abandoned batch's entry before the copies), so look again after
        // each pack until nothing is left to do.
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let next = index::pack_usage(&db)?
                .into_iter()
                .find(|&(id, committed, live)| {
                    let payload = committed.saturating_sub(header);
                    let dead = payload.saturating_sub(live);
                    dead > 0
                        && (dead as f64) >= opts.repack_min_dead * payload as f64
                        && !seen.contains(&id)
                        && !inner
                            .batch_packs
                            .lock()
                            .expect("batch packs lock")
                            .contains_key(&id)
                });
            let Some((id, committed, live)) = next else {
                break;
            };
            seen.insert(id);
            if w.active.as_ref().is_some_and(|p| p.id == id) {
                // Seal it; new entries go to a new pack.
                w.active = None;
            }
            let rows = index::blobs_in_pack(&db, id)?;
            let mut copies = Vec::with_capacity(rows.len());
            let mut ends = std::collections::BTreeMap::new();
            let mut damaged = false;
            for b in &rows {
                let Location::Pack { offset, .. } = b.loc else {
                    continue;
                };
                let e = match files::read_packed_raw(&inner.root, &b.hash, id, offset) {
                    Ok(e) => e,
                    Err(e) => {
                        r.problems.push(format!("pack {id}: blob {}: {e}", b.hash));
                        damaged = true;
                        break;
                    }
                };
                let enc = codec::Encoded {
                    codec: e.codec,
                    data: std::borrow::Cow::Borrowed(&e.data),
                };
                let (nid, noff, end) =
                    w.append(&inner.root, &inner.opts, &b.hash, &enc, e.raw_len, fail)?;
                copies.push((b.hash, nid, noff));
                let x = ends.entry(nid).or_insert(0);
                *x = end.max(*x);
            }
            if damaged {
                // Copies already made are dead space in the new pack.
                continue;
            }
            w.sync(&inner.root, ends.keys().copied())?;
            fail.check(FailPoint::RepackCopied)?;
            let tx = db.transaction()?;
            for (h, nid, noff) in &copies {
                index::move_blob(&tx, h, *nid, *noff)?;
            }
            for (nid, end) in &ends {
                index::pack_committed(&tx, *nid, *end)?;
            }
            index::forget_pack(&tx, id)?;
            tx.commit()?;
            fail.check(FailPoint::RepackCommitted)?;
            // If this fails the file is an orphan, removed at the next open.
            let _ = fs::remove_file(files::pack_path(&inner.root, id));
            r.packs_compacted += 1;
            r.pack_bytes += committed - live;
        }
        drop(w);

        // 4. The capture log.
        let st = index::log_state(&db)?;
        let live = index::live(&db)?;
        let m = index::marks(&db)?.of_live(&live);
        let kept = live.len() + m.pinned.len() + m.trashed.len() + m.page_pins.len();
        let dead_records = st.seq.saturating_sub(kept as u64);
        if dead_records > 0 && dead_records >= opts.log_min_dead {
            let mut log = inner.log.lock().expect("log lock");
            if log.is_none() {
                return Err(crate::log_broken());
            }
            // Close the old file first: Windows may refuse to replace an
            // open one. Until the new one is open, changes are refused.
            *log = None;
            let generation = st.generation + 1;
            let seq = log::rewrite(
                &inner.root,
                generation,
                &live,
                &index::marks(&db)?,
                index::max_id(&db)?,
                fail,
            )?;
            index::set_log_state(
                &db,
                index::LogState {
                    generation,
                    seq,
                    pending: None,
                },
            )?;
            *log = Some(Log::open(&inner.root)?);
            r.log_rewritten = true;
        }
        Ok(r)
    }
}
