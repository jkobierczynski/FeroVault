// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The SQLite index: blob locations and reference counts, captures, and
//! the exchanges in each capture.
//!
//! Everything here can be rebuilt from the manifests and blob files
//! (step 1b); the index exists to make lookups fast.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::files::Location;
use crate::log::Record;
use crate::{CaptureId, CaptureInfo, Error, ExchangeRef, Hash, Manifest, Result, Stats};

const SCHEMA_VERSION: i64 = 3;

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

/// Added in schema 2: where the capture log stands. `seq` records are in
/// the log once the last operation's record (`pending_*`) is appended.
const SCHEMA_2: &str = "
CREATE TABLE log_state (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    generation     INTEGER NOT NULL,
    seq            INTEGER NOT NULL,
    pending_kind   INTEGER,
    pending_id     INTEGER,
    pending_hash   BLOB
);
INSERT INTO log_state (id, generation, seq) VALUES (1, 0, 0);
";

/// Added in schema 3 (cleanup, step 2h): what cleanup needs to know of a
/// capture without reading its manifest (`meta` = 1 once filled in), and
/// pins, trash and last views. Pins, trash and views are kept in the index
/// only: an index rebuild forgets them.
const SCHEMA_3: &str = "
ALTER TABLE captures ADD COLUMN rule TEXT;
ALTER TABLE captures ADD COLUMN collection TEXT;
ALTER TABLE captures ADD COLUMN failed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE captures ADD COLUMN doc BLOB;
ALTER TABLE captures ADD COLUMN meta INTEGER NOT NULL DEFAULT 0;
CREATE TABLE marks (
    capture    INTEGER PRIMARY KEY,
    pinned     INTEGER NOT NULL DEFAULT 0,
    trashed_at INTEGER,
    viewed_at  INTEGER
);
CREATE TABLE page_pins (
    page_url TEXT PRIMARY KEY
);
";

pub(crate) fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    // WAL with full sync: a committed transaction survives a power cut.
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "synchronous", "FULL")?;
    db.busy_timeout(std::time::Duration::from_secs(10))?;
    let v: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    match v {
        0..=2 => {
            let tx = db.unchecked_transaction()?;
            if v == 0 {
                tx.execute_batch(SCHEMA)?;
            }
            if v <= 1 {
                // From 1: generation 0 has no log yet, so open writes one.
                tx.execute_batch(SCHEMA_2)?;
            }
            // From 2: the new columns are filled in from the manifests when
            // the store opens (`meta` = 0 until then).
            tx.execute_batch(SCHEMA_3)?;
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

/// Insert a capture. `id` is given when rebuilding; otherwise SQLite
/// picks the next one, never reusing a deleted id.
pub(crate) fn insert_capture(
    tx: &Transaction<'_>,
    id: Option<CaptureId>,
    m: &Manifest,
    manifest_hash: &Hash,
    uses: &[Hash],
) -> Result<CaptureId> {
    tx.execute(
        "INSERT INTO captures
             (id, manifest, page_url, captured_at, rule, collection, failed, doc, meta)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
        params![
            id,
            manifest_hash.as_bytes(),
            m.page_url,
            m.captured_at,
            m.rule,
            m.collection,
            m.failed.is_some(),
            document_body(m).map(|h| h.as_bytes().to_vec())
        ],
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

/// The body of the page's own document: the first exchange for the page
/// URL. Two captures with the same one are unchanged duplicates.
pub(crate) fn document_body(m: &Manifest) -> Option<Hash> {
    m.exchanges
        .iter()
        .find(|e| e.url == m.page_url)
        .and_then(|e| e.response_body)
}

/// Fill in the schema-3 columns of a capture indexed before them.
pub(crate) fn set_meta(db: &Connection, id: CaptureId, m: &Manifest) -> Result<()> {
    db.execute(
        "UPDATE captures SET rule = ?2, collection = ?3, failed = ?4, doc = ?5, meta = 1
         WHERE id = ?1",
        params![
            id,
            m.rule,
            m.collection,
            m.failed.is_some(),
            document_body(m).map(|h| h.as_bytes().to_vec())
        ],
    )?;
    Ok(())
}

/// Captures whose schema-3 columns are not filled in yet.
pub(crate) fn without_meta(db: &Connection) -> Result<Vec<CaptureInfo>> {
    let mut st = db.prepare(
        "SELECT id, manifest, page_url, captured_at FROM captures WHERE meta = 0 ORDER BY id",
    )?;
    let rows = st.query_map([], capture_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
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

/// Captures not in the trash, oldest first.
pub(crate) fn listed(db: &Connection) -> Result<Vec<CaptureInfo>> {
    let mut st = db.prepare(
        "SELECT id, manifest, page_url, captured_at FROM captures
         WHERE id NOT IN (SELECT capture FROM marks WHERE trashed_at IS NOT NULL)
         ORDER BY id",
    )?;
    let rows = st.query_map([], capture_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// One page of captures outside the trash, newest first: ids below
/// `before`, page URLs starting with `prefix`.
pub(crate) fn listed_page(
    db: &Connection,
    before: Option<CaptureId>,
    prefix: Option<&str>,
    limit: usize,
) -> Result<Vec<CaptureInfo>> {
    let mut st = db.prepare(
        "SELECT id, manifest, page_url, captured_at FROM captures
         WHERE id < ?1
           AND (?2 IS NULL OR substr(page_url, 1, length(?2)) = ?2)
           AND id NOT IN (SELECT capture FROM marks WHERE trashed_at IS NOT NULL)
         ORDER BY id DESC LIMIT ?3",
    )?;
    let rows = st.query_map(
        params![before.unwrap_or(i64::MAX), prefix, limit as i64],
        capture_row,
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Every capture, in the trash or not.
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
    tx.execute("DELETE FROM marks WHERE capture = ?1", [id])?;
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
           AND e.capture NOT IN (SELECT capture FROM marks WHERE trashed_at IS NOT NULL)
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
        dead_pack_bytes: 0,
    })
}

/// The log position the index expects.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LogState {
    pub generation: u64,
    pub seq: u64,
    pub pending: Option<Record>,
}

pub(crate) fn log_state(db: &Connection) -> Result<LogState> {
    let (generation, seq, kind, id, h): (i64, i64, Option<u8>, Option<i64>, Option<Vec<u8>>) = db
        .query_row(
        "SELECT generation, seq, pending_kind, pending_id, pending_hash FROM log_state",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    let pending = match (kind, id) {
        (Some(k), Some(id)) => Some(Record::from_parts(k, id, opt_hash_col(h)?)?),
        _ => None,
    };
    Ok(LogState {
        generation: u64_col(generation),
        seq: u64_col(seq),
        pending,
    })
}

pub(crate) fn set_log_state(db: &Connection, s: LogState) -> Result<()> {
    let (k, id, h) = match s.pending.map(|r| r.parts()) {
        Some((k, id, h)) => (Some(k), Some(id), h.map(|h| h.as_bytes().to_vec())),
        None => (None, None, None),
    };
    db.execute(
        "UPDATE log_state SET generation = ?1, seq = ?2, pending_kind = ?3, pending_id = ?4,
         pending_hash = ?5",
        params![s.generation as i64, s.seq as i64, k, id, h],
    )?;
    Ok(())
}

/// Record that this transaction's operation is the next log record.
pub(crate) fn log_next(tx: &Transaction<'_>, rec: Record) -> Result<()> {
    let mut s = log_state(tx)?;
    s.seq += 1;
    s.pending = Some(rec);
    set_log_state(tx, s)
}

/// Live captures and their manifests, as the log should list them.
pub(crate) fn live(db: &Connection) -> Result<BTreeMap<CaptureId, Hash>> {
    let mut st = db.prepare("SELECT id, manifest FROM captures")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, hash_col(r.get(1)?)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Pins and the trash as the index has them, in the log's terms.
pub(crate) fn marks(db: &Connection) -> Result<crate::log::Marks> {
    let mut m = crate::log::Marks::default();
    let mut st = db.prepare(
        "SELECT capture, pinned, trashed_at FROM marks
         WHERE capture IN (SELECT id FROM captures)",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, bool>(1)?,
            r.get::<_, Option<i64>>(2)?,
        ))
    })?;
    for row in rows {
        let (id, pinned, trashed) = row?;
        if pinned {
            m.pinned.insert(id);
        }
        if let Some(t) = trashed {
            m.trashed.insert(id, t);
        }
    }
    let mut st = db.prepare("SELECT page_url FROM page_pins")?;
    let rows = st.query_map([], |r| r.get::<_, String>(0))?;
    for u in rows {
        m.page_pins.insert(crate::log::page_key(&u?));
    }
    Ok(m)
}

/// Set pins and the trash from the log (index rebuild). A page pin whose
/// page has no capture left cannot be turned back into a URL and is
/// dropped; the count is returned.
pub(crate) fn restore_marks(tx: &Transaction<'_>, m: &crate::log::Marks) -> Result<u64> {
    for id in &m.pinned {
        tx.execute(
            "INSERT INTO marks (capture, pinned) VALUES (?1, 1)
             ON CONFLICT (capture) DO UPDATE SET pinned = 1",
            [id],
        )?;
    }
    for (id, at) in &m.trashed {
        tx.execute(
            "INSERT INTO marks (capture, trashed_at) VALUES (?1, ?2)
             ON CONFLICT (capture) DO UPDATE SET trashed_at = ?2",
            params![id, at],
        )?;
    }
    let mut urls: std::collections::HashMap<Hash, String> = std::collections::HashMap::new();
    {
        let mut st = tx.prepare("SELECT DISTINCT page_url FROM captures")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        for u in rows {
            let u = u?;
            urls.insert(crate::log::page_key(&u), u);
        }
    }
    let mut lost = 0;
    for k in &m.page_pins {
        match urls.get(k) {
            Some(u) => {
                tx.execute(
                    "INSERT OR IGNORE INTO page_pins (page_url) VALUES (?1)",
                    [u],
                )?;
            }
            None => lost += 1,
        }
    }
    Ok(lost)
}

/// Make sure SQLite never hands out an id at or below `max`.
pub(crate) fn reserve_ids(tx: &Transaction<'_>, max: CaptureId) -> Result<()> {
    if max <= 0 {
        return Ok(());
    }
    let n = tx.execute(
        "UPDATE sqlite_sequence SET seq = max(seq, ?1) WHERE name = 'captures'",
        [max],
    )?;
    if n == 0 {
        tx.execute(
            "INSERT INTO sqlite_sequence (name, seq) VALUES ('captures', ?1)",
            [max],
        )?;
    }
    Ok(())
}

/// Blob rows with their full description.
#[derive(Clone, Debug)]
pub(crate) struct BlobRow {
    pub hash: Hash,
    pub loc: Location,
    pub stored: u64,
    pub refcount: u64,
}

fn blob_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<BlobRow> {
    let pack: Option<i64> = r.get(1)?;
    let off: Option<i64> = r.get(2)?;
    Ok(BlobRow {
        hash: hash_col(r.get(0)?)?,
        loc: match (pack, off) {
            (Some(id), Some(o)) => Location::Pack {
                id: u64_col(id),
                offset: u64_col(o),
            },
            _ => Location::Loose,
        },
        stored: u64_col(r.get(3)?),
        refcount: u64_col(r.get(4)?),
    })
}

pub(crate) fn unreferenced(db: &Connection) -> Result<Vec<BlobRow>> {
    let mut st = db
        .prepare("SELECT hash, pack, offset, stored_len, refcount FROM blobs WHERE refcount = 0")?;
    let rows = st.query_map([], blob_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn blobs_in_pack(db: &Connection, id: u64) -> Result<Vec<BlobRow>> {
    let mut st = db.prepare(
        "SELECT hash, pack, offset, stored_len, refcount FROM blobs WHERE pack = ?1
         ORDER BY offset",
    )?;
    let rows = st.query_map([id as i64], blob_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn blob_rows(db: &Connection, hashes: &[Hash]) -> Result<Vec<BlobRow>> {
    let mut st =
        db.prepare("SELECT hash, pack, offset, stored_len, refcount FROM blobs WHERE hash = ?1")?;
    let mut out = Vec::with_capacity(hashes.len());
    for h in hashes {
        if let Some(r) = st.query_row([h.as_bytes()], blob_row).optional()? {
            out.push(r);
        }
    }
    Ok(out)
}

/// Live bytes per pack: (id, committed length, sum of indexed entries).
pub(crate) fn pack_usage(db: &Connection) -> Result<Vec<(u64, u64, u64)>> {
    let mut st = db.prepare(
        "SELECT p.id, p.committed_len, coalesce(sum(b.stored_len), 0)
         FROM packs p LEFT JOIN blobs b ON b.pack = p.id
         GROUP BY p.id ORDER BY p.id",
    )?;
    let rows = st.query_map([], |r| {
        Ok((u64_col(r.get(0)?), u64_col(r.get(1)?), u64_col(r.get(2)?)))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub(crate) fn move_blob(tx: &Transaction<'_>, h: &Hash, id: u64, offset: u64) -> Result<()> {
    tx.execute(
        "UPDATE blobs SET pack = ?2, offset = ?3 WHERE hash = ?1",
        params![h.as_bytes(), id as i64, offset as i64],
    )?;
    Ok(())
}

pub(crate) fn forget_pack(tx: &Transaction<'_>, id: u64) -> Result<()> {
    tx.execute("DELETE FROM packs WHERE id = ?1", [id as i64])?;
    Ok(())
}

pub(crate) fn has_loose(db: &Connection, h: &Hash) -> Result<bool> {
    Ok(db
        .query_row(
            "SELECT 1 FROM blobs WHERE hash = ?1 AND pack IS NULL",
            [h.as_bytes()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The index content that does not depend on where blobs happen to be
/// stored, in a fixed order. Two indexes of the same store state give the
/// same dump.
pub(crate) fn logical_dump(db: &Connection) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let queries = [
        "SELECT 'capture', id, hex(manifest), page_url, captured_at FROM captures ORDER BY id",
        "SELECT 'ref', capture, hex(hash) FROM refs ORDER BY capture, hash",
        "SELECT 'exchange', capture, seq, method, url, hex(request_body), status,
                hex(response_body) FROM exchanges ORDER BY capture, seq",
        "SELECT 'blob', hex(hash), stored_len, raw_len, codec, refcount, pack IS NULL
         FROM blobs WHERE refcount > 0 ORDER BY hash",
        "SELECT 'next id', seq FROM sqlite_sequence WHERE name = 'captures'",
        // Pins and the trash (not views: those are not logged).
        "SELECT 'mark', capture, pinned, trashed_at FROM marks
         WHERE pinned != 0 OR trashed_at IS NOT NULL ORDER BY capture",
        // Page pins that a rebuild can name: those with a capture.
        "SELECT 'page pin', page_url FROM page_pins
         WHERE page_url IN (SELECT page_url FROM captures) ORDER BY page_url",
    ];
    for q in queries {
        let mut st = db.prepare(q)?;
        let n = st.column_count();
        let rows = st.query_map([], |r| {
            let mut s = String::new();
            for i in 0..n {
                let v: rusqlite::types::Value = r.get(i)?;
                s.push_str(&format!("{v:?} "));
            }
            Ok(s)
        })?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

/// The highest capture id SQLite has handed out.
pub(crate) fn max_id(db: &Connection) -> Result<Option<CaptureId>> {
    Ok(db
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'captures'",
            [],
            |r| r.get(0),
        )
        .optional()?)
}
