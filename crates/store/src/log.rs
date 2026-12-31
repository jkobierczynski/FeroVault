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
//! header: "FVLOG1\n\0" | generation: u64 LE | check: [u8; 8]
//! record: kind: u8 | capture id: i64 LE | manifest hash: [u8; 32] | check: [u8; 8]
//! ```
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

const MAGIC: &[u8; 8] = b"FVLOG1\n\0";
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
}

impl Record {
    fn encode(&self) -> [u8; RECORD] {
        let mut b = [0u8; RECORD];
        let (kind, id, h) = match *self {
            Self::Add { id, manifest } => (1u8, id, *manifest.as_bytes()),
            Self::Del { id } => (2u8, id, [0u8; 32]),
        };
        b[0] = kind;
        b[1..9].copy_from_slice(&id.to_le_bytes());
        b[9..41].copy_from_slice(&h);
        let c = check(&b[..41]);
        b[41..].copy_from_slice(&c);
        b
    }

    fn decode(b: &[u8]) -> Option<Self> {
        if b[41..] != check(&b[..41]) {
            return None;
        }
        let id = i64::from_le_bytes(b[1..9].try_into().ok()?);
        match b[0] {
            1 => Some(Self::Add {
                id,
                manifest: Hash::from_slice(&b[9..41])?,
            }),
            2 => Some(Self::Del { id }),
            _ => None,
        }
    }

    /// The form stored in the index's `log_state`.
    pub(crate) fn parts(&self) -> (u8, CaptureId, Option<Hash>) {
        match *self {
            Self::Add { id, manifest } => (1, id, Some(manifest)),
            Self::Del { id } => (2, id, None),
        }
    }

    pub(crate) fn from_parts(kind: u8, id: CaptureId, h: Option<Hash>) -> Result<Self> {
        match (kind, h) {
            (1, Some(manifest)) => Ok(Self::Add { id, manifest }),
            (2, _) => Ok(Self::Del { id }),
            _ => Err(Error::Corrupt(format!(
                "bad pending log record kind {kind}"
            ))),
        }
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
    pub generation: u64,
    pub records: u64,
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
                self.max_id = self.max_id.max(id);
            }
        }
    }
}

/// Read the log, cutting off a torn last record.
pub(crate) fn read(root: &Path) -> Result<Replay> {
    let p = path(root);
    let mut buf = Vec::new();
    File::open(&p)?.read_to_end(&mut buf)?;
    if buf.len() < HEADER || &buf[..8] != MAGIC || buf[16..HEADER] != check(&buf[..16]) {
        return Err(Error::Corrupt("capture log: bad header".into()));
    }
    let mut r = Replay {
        generation: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
        ..Replay::default()
    };
    let body = &buf[HEADER..];
    let whole = body.len() / RECORD;
    let mut good = whole;
    for (i, chunk) in body.as_chunks::<RECORD>().0.iter().enumerate() {
        match Record::decode(chunk) {
            Some(rec @ Record::Add { .. }) => r.apply(rec),
            Some(rec @ Record::Del { .. }) => r.apply(rec),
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

/// Write a complete log for `live` with a new generation: temporary file,
/// fsync, rename. `reserve` is the highest id ever used; if no live capture
/// has it, a delete record for it keeps rebuilds from reusing ids. Returns
/// the number of records.
pub(crate) fn rewrite(
    root: &Path,
    generation: u64,
    live: &BTreeMap<CaptureId, Hash>,
    reserve: Option<CaptureId>,
    fail: &Fail,
) -> Result<u64> {
    let p = path(root);
    let tmp = root.join("captures.log.tmp");
    let mut buf = Vec::with_capacity(HEADER + live.len() * RECORD);
    buf.extend_from_slice(&header(generation));
    for (&id, &manifest) in live {
        buf.extend_from_slice(&Record::Add { id, manifest }.encode());
    }
    let mut records = live.len() as u64;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn torn_tail_is_cut_and_ids_tracked() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (Hash::of(b"a"), Hash::of(b"b"));
        let live = BTreeMap::from([(3, a)]);
        rewrite(dir.path(), 7, &live, Some(1), &Fail::default()).unwrap();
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
        rewrite(dir.path(), 1, &live, Some(5), &Fail::default()).unwrap();
        let mut bytes = fs::read(path(dir.path())).unwrap();
        // Records: add 1, add 2, del 5. Damage the first.
        bytes[HEADER + 3] ^= 1;
        fs::write(path(dir.path()), bytes).unwrap();
        assert!(matches!(read(dir.path()), Err(Error::Corrupt(_))));
    }
}
