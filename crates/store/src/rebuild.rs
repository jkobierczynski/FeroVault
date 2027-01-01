// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Build the index from the capture log, the manifests and the blob files.
//!
//! The log says which captures are live. Their manifests say which blobs
//! they need. Loose blobs are found by name; packed blobs by walking every
//! pack's entry headers. Every blob that is used is read and checked
//! against its hash before the index points at it.
//!
//! The new index is built in `index.sqlite.rebuild` and renamed into place
//! only when complete, so a crash during a rebuild leaves no half index.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use crate::files::{self, Location, ScannedEntry};
use crate::{Hash, Manifest, Result, index, log};

/// What [`crate::Store::rebuild_index`] found.
#[derive(Clone, Debug, Default)]
pub struct RebuildReport {
    /// Captures restored.
    pub captures: u64,
    /// Blobs found for them.
    pub blobs: u64,
    /// Captures or blobs that could not be restored. A capture whose
    /// manifest is lost is left out; a capture missing a body is kept, and
    /// [`crate::Store::check`] reports it.
    pub problems: Vec<String>,
    /// Page pins whose page has no capture left: the log only holds a hash
    /// of the URL, so they cannot be restored.
    pub page_pins_dropped: u64,
}

#[derive(Clone, Copy)]
struct Found {
    loc: Location,
    stored: u64,
    raw: u64,
    codec: u8,
}

struct Blobs<'a> {
    root: &'a Path,
    packed: HashMap<Hash, Vec<(u64, ScannedEntry)>>,
}

impl Blobs<'_> {
    /// A readable copy of `h`, with its content checked.
    fn find(&self, h: &Hash) -> Option<Found> {
        if let Ok((stored, raw, codec)) = files::inspect_loose(self.root, h) {
            return Some(Found {
                loc: Location::Loose,
                stored,
                raw,
                codec,
            });
        }
        for (id, e) in self.packed.get(h)? {
            if files::read_packed_raw(self.root, h, *id, e.offset).is_ok() {
                return Some(Found {
                    loc: Location::Pack {
                        id: *id,
                        offset: e.offset,
                    },
                    stored: e.len,
                    raw: e.raw_len,
                    codec: e.codec,
                });
            }
        }
        None
    }

    fn read(&self, h: &Hash, f: &Found) -> Result<Vec<u8>> {
        match f.loc {
            Location::Loose => files::read_loose(self.root, h),
            Location::Pack { id, offset } => files::read_packed(self.root, h, id, offset),
        }
    }
}

fn with_suffix(p: &Path, s: &str) -> PathBuf {
    PathBuf::from(format!("{}{s}", p.display()))
}

/// Build `index.sqlite` from scratch. The caller holds the store lock and
/// has removed any old index.
pub(crate) fn rebuild(root: &Path) -> Result<RebuildReport> {
    let target = root.join("index.sqlite");
    let tmp = root.join("index.sqlite.rebuild");
    for s in ["", "-wal", "-shm", "-journal"] {
        let _ = fs::remove_file(with_suffix(&tmp, s));
    }
    let replay = log::read(root)?;
    let mut report = RebuildReport::default();

    let mut packed: HashMap<Hash, Vec<(u64, ScannedEntry)>> = HashMap::new();
    let mut pack_ends = BTreeMap::new();
    for entry in fs::read_dir(root.join("packs"))? {
        let entry = entry?;
        let Some(id) = entry.file_name().to_str().and_then(files::pack_id) else {
            continue;
        };
        let (entries, end) = files::scan_pack(root, id)?;
        if end == 0 {
            report.problems.push(format!("pack {id}: bad header"));
            continue;
        }
        pack_ends.insert(id, end);
        for e in entries {
            packed.entry(e.hash).or_default().push((id, e));
        }
    }
    let blobs = Blobs { root, packed };

    let mut db = index::open(&tmp)?;
    let tx = db.transaction()?;
    let mut inserted: HashSet<Hash> = HashSet::new();
    for (&id, &mh) in &replay.live {
        let Some(mf) = blobs.find(&mh) else {
            report
                .problems
                .push(format!("capture {id}: manifest {mh} is missing"));
            continue;
        };
        let m = match blobs.read(&mh, &mf).and_then(|b| Manifest::from_bytes(&b)) {
            Ok(m) => m,
            Err(e) => {
                report.problems.push(format!("capture {id}: manifest: {e}"));
                continue;
            }
        };
        let mut uses = m.blobs();
        uses.push(mh);
        uses.sort();
        uses.dedup();
        let mut present = Vec::with_capacity(uses.len());
        for h in uses {
            if !inserted.contains(&h) {
                let found = if h == mh { Some(mf) } else { blobs.find(&h) };
                let Some(f) = found else {
                    report
                        .problems
                        .push(format!("capture {id}: blob {h} is missing"));
                    continue;
                };
                index::insert_blob(&tx, &h, f.loc, f.stored, f.raw, f.codec)?;
                inserted.insert(h);
                report.blobs += 1;
            }
            present.push(h);
        }
        index::insert_capture(&tx, Some(id), &m, &mh, &present)?;
        report.captures += 1;
    }
    for (id, end) in pack_ends {
        index::pack_committed(&tx, id, end)?;
    }
    index::reserve_ids(&tx, replay.max_id)?;
    report.page_pins_dropped = index::restore_marks(&tx, &replay.marks)?;
    index::set_log_state(
        &tx,
        index::LogState {
            generation: replay.generation,
            seq: replay.records,
            pending: None,
        },
    )?;
    tx.commit()?;
    // Leave a single self-contained file to rename.
    db.pragma_update(None, "journal_mode", "DELETE")?;
    db.close().map_err(|(_, e)| e)?;
    fs::OpenOptions::new().write(true).open(&tmp)?.sync_all()?;
    fs::rename(&tmp, &target)?;
    files::sync_dir(root)?;
    let _ = File::open(&target)?;
    Ok(report)
}
