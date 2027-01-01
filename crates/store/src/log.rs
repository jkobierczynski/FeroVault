// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The capture log: which captures exist, outside SQLite.
//!
//! Manifests alone cannot say which captures are live: a deleted capture's
//! manifest can stay in a pack file until compaction. So every add and
//! delete is also appended to `captures.log`, and an index rebuild replays
//! it.
//!
//! ```text
//! header: "FVLOG2\n\0" | generation: u64 LE | check: [u8; 8]
//! record: kind: u8 | capture id: i64 LE | value: [u8; 32] | check: [u8; 8]
//! ```
//!
//! Kinds and their value:
//!
//! | kind | record | value |
//! | --- | --- | --- |
//! | 1 | add | manifest hash |
//! | 2 | delete | zero |
//! | 3 | pin | zero |
//! | 4 | unpin | zero |
//! | 5 | to the trash | time in ms (i64 LE), then zero |
//! | 6 | out of the trash | zero |
//! | 7 | pin a page (id 0) | BLAKE3 of the page URL |
//! | 8 | unpin a page (id 0) | BLAKE3 of the page URL |
//!
//! Version 1 (`FVLOG1`) had kinds 1 and 2 only. A version-1 log is read,
//! and rewritten as version 2 when the store opens, before any new kind is
//! appended: a program that only knows version 1 refuses the new header
//! instead of taking a new record for a torn tail.
//!
//! `check` is the first 8 bytes of the BLAKE3 hash of the bytes before it.
//! Records have a fixed size, so a torn tail is easy to find and cut off.
//!
//! The index is written first and the log second. The index remembers the
//! last record it expects (`log_state`), so after a crash between the two
//! the missing record is appended on open. Compaction rewrites the log to
//! the live captures under a new generation.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::files::sync_dir;
use crate::{CaptureId, Error, Fail, FailPoint, Hash, Result};

const MAGIC: &[u8; 8] = b"FVLOG2\n\0";
const MAGIC_V1: &[u8; 8] = b"FVLOG1\n\0";
pub(crate) const HEADER: usize = 8 + 8 + 8;
pub(crate) const RECORD: usize = 1 + 8 + 32 + 8;

pub(crate) fn path(root: &Path) -> PathBuf {
    root.join("captures.log")
}

/// One log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Record {
    Add { id: CaptureId, manifest: Hash },
    Del { id: CaptureId },
    Pin { id: CaptureId },
    Unpin { id: CaptureId },
    Trash { id: CaptureId, at_ms: i64 },
    Restore { id: CaptureId },
    PinPage { page: Hash },
    UnpinPage { page: Hash },
}

/// The hash a page pin is logged under.
pub(crate) fn page_key(page_url: &str) -> Hash {
    Hash::of(page_url.as_bytes())
}

fn time_value(at_ms: i64) -> [u8; 32] {
    let mut v = [0u8; 32];
    v[..8].copy_from_slice(&at_ms.to_le_bytes());
    v
}

impl Record {
    fn encode(&self) -> [u8; RECORD] {
        let mut b = [0u8; RECORD];
        let (kind, id, h) = self.raw();
        b[0] = kind;
        b[1..9].copy_from_slice(&id.to_le_bytes());
        b[9..41].copy_from_slice(&h);
        let c = check(&b[..41]);
        b[41..].copy_from_slice(&c);
        b
    }

    /// Kind, id and the 32-byte value.
    fn raw(&self) -> (u8, CaptureId, [u8; 32]) {
        let z = [0u8; 32];
        match *self {
            Self::Add { id, manifest } => (1, id, *manifest.as_bytes()),
            Self::Del { id } => (2, id, z),
            Self::Pin { id } => (3, id, z),
            Self::Unpin { id } => (4, id, z),
            Self::Trash { id, at_ms } => (5, id, time_value(at_ms)),
            Self::Restore { id } => (6, id, z),
            Self::PinPage { page } => (7, 0, *page.as_bytes()),
            Self::UnpinPage { page } => (8, 0, *page.as_bytes()),
        }
    }

    fn from_raw(kind: u8, id: CaptureId, v: &[u8]) -> Option<Self> {
        Some(match kind {
            1 => Self::Add {
                id,
                manifest: Hash::from_slice(v)?,
            },
            2 => Self::Del { id },
            3 => Self::Pin { id },
            4 => Self::Unpin { id },
            5 => Self::Trash {
                id,
                at_ms: i64::from_le_bytes(v.get(..8)?.try_into().ok()?),
            },
            6 => Self::Restore { id },
            7 => Self::PinPage {
                page: Hash::from_slice(v)?,
            },
            8 => Self::UnpinPage {
                page: Hash::from_slice(v)?,
            },
            _ => return None,
        })
    }

    /// `version` 1 knows only adds and deletes.
    fn decode(b: &[u8], version: u8) -> Option<Self> {
        if b[41..] != check(&b[..41]) || (version < 2 && b[0] > 2) {
            return None;
        }
        let id = i64::from_le_bytes(b[1..9].try_into().ok()?);
        Self::from_raw(b[0], id, &b[9..41])
    }

    /// The form stored in the index's `log_state`.
    pub(crate) fn parts(&self) -> (u8, CaptureId, Option<Hash>) {
        let (k, id, v) = self.raw();
        (k, id, (v != [0u8; 32]).then(|| Hash::from_bytes(v)))
    }

    pub(crate) fn from_parts(kind: u8, id: CaptureId, h: Option<Hash>) -> Result<Self> {
        let v = h.map_or([0u8; 32], |h| *h.as_bytes());
        Self::from_raw(kind, id, &v)
            .ok_or_else(|| Error::Corrupt(format!("bad pending log record kind {kind}")))
    }
}

/// Pins and the trash, as the log says (views are not logged).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Marks {
    pub pinned: std::collections::BTreeSet<CaptureId>,
    pub trashed: BTreeMap<CaptureId, i64>,
    /// BLAKE3 of the page URL ([`page_key`]).
    pub page_pins: std::collections::BTreeSet<Hash>,
}

impl Marks {
    /// Only what concerns live captures (page pins stay).
    pub(crate) fn of_live(mut self, live: &BTreeMap<CaptureId, Hash>) -> Self {
        self.pinned.retain(|id| live.contains_key(id));
        self.trashed.retain(|id, _| live.contains_key(id));
        self
    }
}

fn check(b: &[u8]) -> [u8; 8] {
    blake3::hash(b).as_bytes()[..8].try_into().expect("8 bytes")
}

fn header(generation: u64) -> [u8; HEADER] {
    let mut b = [0u8; HEADER];
    b[..8].copy_from_slice(MAGIC);
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    let c = check(&b[..16]);
    b[16..].copy_from_slice(&c);
    b
}

/// What a log file says.
#[derive(Debug, Default)]
pub(crate) struct Replay {
    /// Format version (1 or 2).
    pub version: u8,
    pub generation: u64,
    pub records: u64,
    /// Pins and trash of live captures, and page pins.
    pub marks: Marks,
    /// Live captures and their manifests.
    pub live: BTreeMap<CaptureId, Hash>,
    /// Highest id the log mentions, so ids are never reused.
    pub max_id: CaptureId,
}

impl Replay {
    pub(crate) fn apply(&mut self, rec: Record) {
        match rec {
            Record::Add { id, manifest } => {
                self.live.insert(id, manifest);
                self.max_id = self.max_id.max(id);
            }
            Record::Del { id } => {
                self.live.remove(&id);
                self.marks.pinned.remove(&id);
                self.marks.trashed.remove(&id);
                self.max_id = self.max_id.max(id);
            }
            Record::Pin { id } => {
                self.marks.pinned.insert(id);
            }
            Record::Unpin { id } => {
                self.marks.pinned.remove(&id);
            }
            Record::Trash { id, at_ms } => {
                self.marks.trashed.insert(id, at_ms);
            }
            Record::Restore { id } => {
                self.marks.trashed.remove(&id);
            }
            Record::PinPage { page } => {
                self.marks.page_pins.insert(page);
            }
            Record::UnpinPage { page } => {
                self.marks.page_pins.remove(&page);
            }
        }
    }
}

/// Read the log, cutting off a torn last record.
pub(crate) fn read(root: &Path) -> Result<Replay> {
    let p = path(root);
    let mut buf = Vec::new();
    File::open(&p)?.read_to_end(&mut buf)?;
    if buf.len() < HEADER || buf[16..HEADER] != check(&buf[..16]) {
        return Err(Error::Corrupt("capture log: bad header".into()));
    }
    let version = match &buf[..8] {
        m if m == MAGIC => 2,
        m if m == MAGIC_V1 => 1,
        _ => return Err(Error::Corrupt("capture log: bad header".into())),
    };
    let mut r = Replay {
        version,
        generation: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
        ..Replay::default()
    };
    let body = &buf[HEADER..];
    let whole = body.len() / RECORD;
    let mut good = whole;
    for (i, chunk) in body.as_chunks::<RECORD>().0.iter().enumerate() {
        match Record::decode(chunk, version) {
            Some(rec) => r.apply(rec),
            // Only the last record can be torn; anything earlier is damage.
            None if i + 1 == whole => {
                good = i;
                break;
            }
            None => return Err(Error::Corrupt(format!("capture log: bad record {i}"))),
        }
    }
    r.records = good as u64;
    let len = (HEADER + good * RECORD) as u64;
    if len < buf.len() as u64 {
        let f = OpenOptions::new().write(true).open(&p)?;
        f.set_len(len)?;
        f.sync_all()?;
    }
    Ok(r)
}

/// The open log, appended to after each index commit.
pub(crate) struct Log {
    file: File,
}

impl Log {
    pub(crate) fn open(root: &Path) -> Result<Self> {
        Ok(Self {
            file: OpenOptions::new().append(true).open(path(root))?,
        })
    }

    pub(crate) fn append(&mut self, rec: Record, fail: &Fail) -> Result<()> {
        let b = rec.encode();
        if fail.hit(FailPoint::LogAppend) {
            self.file.write_all(&b[..RECORD / 2])?;
            return Err(Error::Injected);
        }
        self.file.write_all(&b)?;
        self.file.sync_data()?;
        Ok(())
    }
}

/// Write a complete log for `live` and its `marks` with a new generation:
/// temporary file, fsync, rename. `reserve` is the highest id ever used; if
/// no live capture has it, a delete record for it keeps rebuilds from
/// reusing ids. Returns the number of records.
pub(crate) fn rewrite(
    root: &Path,
    generation: u64,
    live: &BTreeMap<CaptureId, Hash>,
    marks: &Marks,
    reserve: Option<CaptureId>,
    fail: &Fail,
) -> Result<u64> {
    let p = path(root);
    let tmp = root.join("captures.log.tmp");
    let mut recs: Vec<Record> = live
        .iter()
        .map(|(&id, &manifest)| Record::Add { id, manifest })
        .collect();
    let marks = marks.clone().of_live(live);
    recs.extend(marks.pinned.iter().map(|&id| Record::Pin { id }));
    recs.extend(
        marks
            .trashed
            .iter()
            .map(|(&id, &at_ms)| Record::Trash { id, at_ms }),
    );
    recs.extend(marks.page_pins.iter().map(|&page| Record::PinPage { page }));
    let mut buf = Vec::with_capacity(HEADER + (recs.len() + 1) * RECORD);
    buf.extend_from_slice(&header(generation));
    for r in &recs {
        buf.extend_from_slice(&r.encode());
    }
    let mut records = recs.len() as u64;
    if let Some(max) = reserve
        && live.keys().next_back().is_none_or(|&m| m < max)
    {
        buf.extend_from_slice(&Record::Del { id: max }.encode());
        records += 1;
    }
    let mut f = File::create(&tmp)?;
    f.write_all(&buf)?;
    f.sync_all()?;
    drop(f);
    fail.check(FailPoint::LogTmpWritten)?;
    fs::rename(&tmp, &p)?;
    sync_dir(root)?;
    fail.check(FailPoint::LogRenamed)?;
    Ok(records)
}

/// A version-1 log with adds only, as stores before 2h1 wrote it (tests).
#[cfg(test)]
pub(crate) fn write_v1(root: &Path, generation: u64, live: &BTreeMap<CaptureId, Hash>) {
    let mut b = Vec::new();
    b.extend_from_slice(MAGIC_V1);
    b.extend_from_slice(&generation.to_le_bytes());
    let c = check(&b[..16]);
    b.extend_from_slice(&c);
    for (&id, &manifest) in live {
        b.extend_from_slice(&Record::Add { id, manifest }.encode());
    }
    fs::write(path(root), b).expect("write log");
}

/// The format version of the log file on disk (tests).
#[cfg(test)]
pub(crate) fn version(root: &Path) -> u8 {
    read(root).expect("log").version
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_1_knows_only_adds_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        write_v1(dir.path(), 3, &BTreeMap::from([(1, Hash::of(b"a"))]));
        // A pin record after a version-1 header is not valid there: as the
        // last record it is cut off like a torn write.
        let mut f = OpenOptions::new()
            .append(true)
            .open(path(dir.path()))
            .unwrap();
        f.write_all(&Record::Pin { id: 1 }.encode()).unwrap();
        drop(f);
        let r = read(dir.path()).unwrap();
        assert_eq!((r.version, r.records), (1, 1));
        assert!(r.marks.pinned.is_empty());
        // In version 2 every kind round-trips, through the file and through
        // the index's pending form.
        let recs = [
            Record::Add {
                id: 4,
                manifest: Hash::of(b"m"),
            },
            Record::Pin { id: 4 },
            Record::Trash {
                id: 4,
                at_ms: 1_767_225_600_000,
            },
            Record::PinPage {
                page: page_key("https://a.example/"),
            },
            Record::Unpin { id: 4 },
            Record::Restore { id: 4 },
            Record::UnpinPage {
                page: page_key("https://a.example/"),
            },
            Record::Trash { id: 4, at_ms: 0 },
            Record::Del { id: 4 },
        ];
        for r in recs {
            let (k, id, h) = r.parts();
            assert_eq!(Record::from_parts(k, id, h).unwrap(), r);
            assert_eq!(Record::decode(&r.encode(), 2), Some(r));
        }
    }

    #[test]
    fn torn_tail_is_cut_and_ids_tracked() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (Hash::of(b"a"), Hash::of(b"b"));
        let live = BTreeMap::from([(3, a)]);
        rewrite(
            dir.path(),
            7,
            &live,
            &Marks::default(),
            Some(1),
            &Fail::default(),
        )
        .unwrap();
        let mut log = Log::open(dir.path()).unwrap();
        log.append(Record::Add { id: 9, manifest: b }, &Fail::default())
            .unwrap();
        log.append(Record::Del { id: 3 }, &Fail::default()).unwrap();
        drop(log);
        let mut f = OpenOptions::new()
            .append(true)
            .open(path(dir.path()))
            .unwrap();
        f.write_all(&[1, 2, 3]).unwrap();
        drop(f);
        let r = read(dir.path()).unwrap();
        assert_eq!(r.generation, 7);
        // 1 is below the live id 3, so no reserve record.
        assert_eq!(r.records, 3);
        assert_eq!(r.live, BTreeMap::from([(9, b)]));
        assert_eq!(r.max_id, 9);
        assert_eq!(
            fs::metadata(path(dir.path())).unwrap().len(),
            (HEADER + 3 * RECORD) as u64
        );
    }

    #[test]
    fn damage_before_the_end_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let live = BTreeMap::from([(1, Hash::of(b"a")), (2, Hash::of(b"b"))]);
        rewrite(
            dir.path(),
            1,
            &live,
            &Marks::default(),
            Some(5),
            &Fail::default(),
        )
        .unwrap();
        let mut bytes = fs::read(path(dir.path())).unwrap();
        // Records: add 1, add 2, del 5. Damage the first.
        bytes[HEADER + 3] ^= 1;
        fs::write(path(dir.path()), bytes).unwrap();
        assert!(matches!(read(dir.path()), Err(Error::Corrupt(_))));
    }
}
