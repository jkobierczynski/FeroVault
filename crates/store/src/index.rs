// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The SQLite index: blob locations and reference counts, captures, and
//! the exchanges in each capture.
//!
//! Everything here can be rebuilt from the manifests and blob files
//! (step 1b); the index exists to make lookups fast.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::files::Location;
use crate::{CaptureId, CaptureInfo, Error, ExchangeRef, Hash, Manifest, Result, Stats};

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE blobs (
    hash       BLOB PRIMARY KEY,
    pack       INTEGER,            -- NULL: loose file
    offset     INTEGER,
    stored_len INTEGER NOT NULL,
    raw_len    INTEGER NOT NULL,
    codec      INTEGER NOT NULL,
    refcount   INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE packs (
    id            INTEGER PRIMARY KEY,
    committed_len INTEGER NOT NULL
);
CREATE TABLE captures (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    manifest    BLOB NOT NULL,
    page_url    TEXT NOT NULL,
    captured_at INTEGER NOT NULL
);
CREATE INDEX captures_url ON captures(page_url);
CREATE TABLE refs (
    capture INTEGER NOT NULL,
    hash    BLOB NOT NULL,
    PRIMARY KEY (capture, hash)
) WITHOUT ROWID;
CREATE INDEX refs_hash ON refs(hash);
CREATE TABLE exchanges (
    capture       INTEGER NOT NULL,
    seq           INTEGER NOT NULL,
    method        TEXT NOT NULL,
    url           TEXT NOT NULL,
    request_body  BLOB,
    status        INTEGER NOT NULL,
    response_body BLOB,
    PRIMARY KEY (capture, seq)
) WITHOUT ROWID;
CREATE INDEX exchanges_url ON exchanges(url, method);
";

pub(crate) fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    // WAL with full sync: a committed transaction survives a power cut.
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "synchronous", "FULL")?;
    db.busy_timeout(std::time::Duration::from_secs(10))?;
    let v: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    match v {
        0 => {
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
        }
        SCHEMA_VERSION => {}
        v => {
            return Err(Error::Invalid(format!(
                "index schema {v} is newer than this program ({SCHEMA_VERSION})"
            )));
        }
    }
    Ok(db)
}

fn hash_col(b: Vec<u8>) -> rusqlite::Result<Hash> {
    Hash::from_slice(&b).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            "hash is not 32 bytes".into(),
        )
    })
}

fn opt_hash_col(b: Option<Vec<u8>>) -> rusqlite::Result<Option<Hash>> {
    b.map(hash_col).transpose()
}

fn u64_col(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

pub(crate) fn blob_location(db: &Connection, h: &Hash) -> Result<Option<Location>> {
    Ok(db
        .query_row(
            "SELECT pack, offset FROM blobs WHERE hash = ?1",
            [h.as_bytes()],
            |r| {
                let pack: Option<i64> = r.get(0)?;
                let offset: Option<i64> = r.get(1)?;
                Ok(match (pack, offset) {
                    (Some(id), Some(off)) => Location::Pack {
                        id: u64_col(id),
                        offset: u64_col(off),
                    },
                    _ => Location::Loose,
                })
            },
        )
        .optional()?)
}

pub(crate) fn blob_exists(db: &Connection, h: &Hash) -> Result<bool> {
    Ok(db
        .query_row(
            "SELECT 1 FROM blobs WHERE hash = ?1",
            [h.as_bytes()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

pub(crate) fn insert_blob(
    tx: &Transaction<'_>,
    h: &Hash,
    loc: Location,
    stored: u64,
    raw: u64,
    codec: u8,
) -> Result<()> {
    let (pack, offset) = match loc {
        Location::Loose => (None, None),
        Location::Pack { id, offset } => (Some(id as i64), Some(offset as i64)),
    };
    // If another batch stored the same content first, its copy wins; ours
    // is unreferenced space.
    tx.execute(
        "INSERT OR IGNORE INTO blobs (hash, pack, offset, stored_len, raw_len, codec, refcount)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
        params![h.as_bytes(), pack, offset, stored as i64, raw as i64, codec],
    )?;
    Ok(())
}

pub(crate) fn pack_committed(tx: &Transaction<'_>, id: u64, end: u64) -> Result<()> {
    tx.execute(
        "INSERT INTO packs (id, committed_len) VALUES (?1, ?2)
         ON CONFLICT(id) DO UPDATE SET committed_len = max(committed_len, excluded.committed_len)",
        params![id as i64, end as i64],
    )?;
    Ok(())
}

pub(crate) fn packs(db: &Connection) -> Result<Vec<(u64, u64)>> {
    let mut st = db.prepare("SELECT id, committed_len FROM packs ORDER BY id")?;
    let rows = st.query_map([], |r| Ok((u64_col(r.get(0)?), u64_col(r.get(1)?))))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn insert_capture(
    tx: &Transaction<'_>,
    m: &Manifest,
    manifest_hash: &Hash,
    uses: &[Hash],
) -> Result<CaptureId> {
    tx.execute(
        "INSERT INTO captures (manifest, page_url, captured_at) VALUES (?1, ?2, ?3)",
        params![manifest_hash.as_bytes(), m.page_url, m.captured_at],
    )?;
    let id = tx.last_insert_rowid();
    {
        let mut r = tx.prepare("INSERT INTO refs (capture, hash) VALUES (?1, ?2)")?;
        let mut inc = tx.prepare("UPDATE blobs SET refcount = refcount + 1 WHERE hash = ?1")?;
        for h in uses {
            r.execute(params![id, h.as_bytes()])?;
            inc.execute([h.as_bytes()])?;
        }
        let mut ex = tx.prepare(
            "INSERT INTO exchanges (capture, seq, method, url, request_body, status, response_body)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (seq, e) in m.exchanges.iter().enumerate() {
            ex.execute(params![
                id,
                seq as i64,
                e.method,
                e.url,
                e.request_body.as_ref().map(|h| h.as_bytes().to_vec()),
                e.status,
                e.response_body.as_ref().map(|h| h.as_bytes().to_vec()),
            ])?;
        }
    }
    Ok(id)
}

fn capture_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CaptureInfo> {
    Ok(CaptureInfo {
        id: r.get(0)?,
        manifest: hash_col(r.get(1)?)?,
        page_url: r.get(2)?,
        captured_at: r.get(3)?,
    })
}

pub(crate) fn capture(db: &Connection, id: CaptureId) -> Result<Option<CaptureInfo>> {
    Ok(db
        .query_row(
            "SELECT id, manifest, page_url, captured_at FROM captures WHERE id = ?1",
            [id],
            capture_row,
        )
        .optional()?)
}

pub(crate) fn captures(db: &Connection) -> Result<Vec<CaptureInfo>> {
    let mut st =
        db.prepare("SELECT id, manifest, page_url, captured_at FROM captures ORDER BY id")?;
    let rows = st.query_map([], capture_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The blobs a capture holds a reference to, sorted.
pub(crate) fn capture_refs(db: &Connection, id: CaptureId) -> Result<Vec<Hash>> {
    let mut st = db.prepare("SELECT hash FROM refs WHERE capture = ?1 ORDER BY hash")?;
    let rows = st.query_map([id], |r| hash_col(r.get(0)?))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn exchange_count(db: &Connection, id: CaptureId) -> Result<u64> {
    let n: i64 = db.query_row(
        "SELECT count(*) FROM exchanges WHERE capture = ?1",
        [id],
        |r| r.get(0),
    )?;
    Ok(u64_col(n))
}

pub(crate) fn delete_capture(tx: &Transaction<'_>, id: CaptureId) -> Result<()> {
    tx.execute("DELETE FROM exchanges WHERE capture = ?1", [id])?;
    tx.execute("DELETE FROM refs WHERE capture = ?1", [id])?;
    tx.execute("DELETE FROM captures WHERE id = ?1", [id])?;
    Ok(())
}

/// Drop one reference. Returns the new count, the location and stored size.
pub(crate) fn release(tx: &Transaction<'_>, h: &Hash) -> Result<(u64, Location, u64)> {
    tx.execute(
        "UPDATE blobs SET refcount = refcount - 1 WHERE hash = ?1 AND refcount > 0",
        [h.as_bytes()],
    )?;
    let row = tx
        .query_row(
            "SELECT refcount, pack, offset, stored_len FROM blobs WHERE hash = ?1",
            [h.as_bytes()],
            |r| {
                let refs: i64 = r.get(0)?;
                let pack: Option<i64> = r.get(1)?;
                let off: Option<i64> = r.get(2)?;
                let stored: i64 = r.get(3)?;
                let loc = match (pack, off) {
                    (Some(id), Some(o)) => Location::Pack {
                        id: u64_col(id),
                        offset: u64_col(o),
                    },
                    _ => Location::Loose,
                };
                Ok((u64_col(refs), loc, u64_col(stored)))
            },
        )
        .optional()?;
    row.ok_or_else(|| Error::Corrupt(format!("capture refers to unindexed blob {h}")))
}

pub(crate) fn forget_blob(tx: &Transaction<'_>, h: &Hash) -> Result<()> {
    tx.execute("DELETE FROM blobs WHERE hash = ?1", [h.as_bytes()])?;
    Ok(())
}

pub(crate) fn find(db: &Connection, method: &str, url: &str) -> Result<Vec<ExchangeRef>> {
    let mut st = db.prepare(
        "SELECT e.capture, e.seq, e.method, e.url, e.request_body, e.status, e.response_body,
                c.captured_at
         FROM exchanges e JOIN captures c ON c.id = e.capture
         WHERE e.url = ?1 AND e.method = ?2
         ORDER BY c.captured_at DESC, e.capture DESC, e.seq",
    )?;
    let rows = st.query_map(params![url, method], |r| {
        Ok(ExchangeRef {
            capture: r.get(0)?,
            seq: r.get(1)?,
            method: r.get(2)?,
            url: r.get(3)?,
            request_body: opt_hash_col(r.get(4)?)?,
            status: r.get(5)?,
            response_body: opt_hash_col(r.get(6)?)?,
            captured_at: r.get(7)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn all_blobs(db: &Connection) -> Result<Vec<(Hash, u64)>> {
    let mut st = db.prepare("SELECT hash, refcount FROM blobs")?;
    let rows = st.query_map([], |r| Ok((hash_col(r.get(0)?)?, u64_col(r.get(1)?))))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn stats(db: &Connection) -> Result<Stats> {
    let captures: i64 = db.query_row("SELECT count(*) FROM captures", [], |r| r.get(0))?;
    let (blobs, stored, raw): (i64, i64, i64) = db.query_row(
        "SELECT count(*), coalesce(sum(stored_len), 0), coalesce(sum(raw_len), 0)
         FROM blobs WHERE refcount > 0",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let unref: i64 = db.query_row("SELECT count(*) FROM blobs WHERE refcount = 0", [], |r| {
        r.get(0)
    })?;
    Ok(Stats {
        captures: u64_col(captures),
        blobs: u64_col(blobs),
        stored_bytes: u64_col(stored),
        raw_bytes: u64_col(raw),
        unreferenced: u64_col(unref),
    })
}
