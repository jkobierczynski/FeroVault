// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Pins, the trash and last views (DESIGN "Limits" and "Cleanup").
//!
//! - A pinned capture, or any capture of a pinned page, is never removed
//!   by cleanup.
//! - A manual deletion moves a capture to the trash: replay and
//!   [`Store::captures`] no longer see it, but its data stays (and counts
//!   towards quotas) until cleanup removes it after the trash time, or the
//!   trash is emptied.
//! - Replay notes when a page was last viewed; cleanup removes the least
//!   recently viewed captures last.
//!
//! These marks live in the index only. An index rebuild forgets them: the
//! trash comes back as normal captures, and pins are lost.

use rusqlite::{OptionalExtension, params};

use crate::{CaptureId, CaptureInfo, Deleted, Error, Result, Store, index};

impl Store {
    fn mark(&self, id: CaptureId, set: &str, value: Option<i64>) -> Result<()> {
        let db = self.inner.db();
        if index::capture(&db, id)?.is_none() {
            return Err(Error::CaptureNotFound(id));
        }
        db.execute("INSERT OR IGNORE INTO marks (capture) VALUES (?1)", [id])?;
        db.execute(
            &format!("UPDATE marks SET {set} = ?2 WHERE capture = ?1"),
            params![id, value],
        )?;
        Ok(())
    }

    /// Pin a capture: cleanup never removes it.
    pub fn pin(&self, id: CaptureId) -> Result<()> {
        self.mark(id, "pinned", Some(1))
    }

    /// Remove a capture's pin.
    pub fn unpin(&self, id: CaptureId) -> Result<()> {
        self.mark(id, "pinned", Some(0))
    }

    /// Pin a page: cleanup never removes any capture of it, also later
    /// ones.
    pub fn pin_page(&self, page_url: &str) -> Result<()> {
        self.inner.db().execute(
            "INSERT OR IGNORE INTO page_pins (page_url) VALUES (?1)",
            [page_url],
        )?;
        Ok(())
    }

    /// Remove a page's pin.
    pub fn unpin_page(&self, page_url: &str) -> Result<()> {
        self.inner
            .db()
            .execute("DELETE FROM page_pins WHERE page_url = ?1", [page_url])?;
        Ok(())
    }

    /// Pinned pages.
    pub fn pinned_pages(&self) -> Result<Vec<String>> {
        let db = self.inner.db();
        let mut st = db.prepare("SELECT page_url FROM page_pins ORDER BY page_url")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether a capture is pinned, itself or through its page.
    pub fn is_pinned(&self, id: CaptureId) -> Result<bool> {
        let db = self.inner.db();
        let c = index::capture(&db, id)?.ok_or(Error::CaptureNotFound(id))?;
        let own: Option<bool> = db
            .query_row("SELECT pinned FROM marks WHERE capture = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        let page: bool = db.query_row(
            "SELECT count(*) > 0 FROM page_pins WHERE page_url = ?1",
            [&c.page_url],
            |r| r.get(0),
        )?;
        Ok(own == Some(true) || page)
    }

    /// A manual deletion: move the capture to the trash at `at_ms`.
    pub fn trash(&self, id: CaptureId, at_ms: i64) -> Result<()> {
        self.mark(id, "trashed_at", Some(at_ms))?;
        self.inner.hidden.write().expect("hidden lock").insert(id);
        Ok(())
    }

    /// Take a capture out of the trash.
    pub fn restore(&self, id: CaptureId) -> Result<()> {
        self.mark(id, "trashed_at", None)?;
        self.inner.hidden.write().expect("hidden lock").remove(&id);
        Ok(())
    }

    /// Whether replay may use a capture: it is not in the trash and was
    /// not deleted. Cheap (memory only), for every replayed request.
    pub fn is_replayable(&self, id: CaptureId) -> bool {
        !self.inner.hidden.read().expect("hidden lock").contains(&id)
    }

    /// Captures in the trash, with when they went there, oldest first.
    pub fn trashed(&self) -> Result<Vec<(CaptureInfo, i64)>> {
        let db = self.inner.db();
        let mut st = db.prepare(
            "SELECT c.id, c.manifest, c.page_url, c.captured_at, m.trashed_at
             FROM captures c JOIN marks m ON m.capture = c.id
             WHERE m.trashed_at IS NOT NULL ORDER BY m.trashed_at, c.id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                CaptureInfo {
                    id: r.get(0)?,
                    manifest: crate::Hash::from_slice(&r.get::<_, Vec<u8>>(1)?).ok_or_else(
                        || {
                            rusqlite::Error::FromSqlConversionFailure(
                                1,
                                rusqlite::types::Type::Blob,
                                "hash is not 32 bytes".into(),
                            )
                        },
                    )?,
                    page_url: r.get(2)?,
                    captured_at: r.get(3)?,
                },
                r.get(4)?,
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Delete everything in the trash now.
    pub fn empty_trash(&self) -> Result<Deleted> {
        let mut out = Deleted::default();
        for (c, _) in self.trashed()? {
            let d = self.delete(c.id)?;
            out.blobs_released += d.blobs_released;
            out.bytes_released += d.bytes_released;
        }
        Ok(out)
    }

    /// Note that a capture was viewed at `at_ms` (replay of its page).
    pub fn note_view(&self, id: CaptureId, at_ms: i64) -> Result<()> {
        let db = self.inner.db();
        db.execute(
            "INSERT INTO marks (capture, viewed_at)
             SELECT ?1, ?2 WHERE EXISTS (SELECT 1 FROM captures WHERE id = ?1)
             ON CONFLICT (capture) DO UPDATE
                 SET viewed_at = max(coalesce(viewed_at, 0), excluded.viewed_at)",
            params![id, at_ms],
        )?;
        Ok(())
    }

    /// When a capture was last viewed.
    pub fn viewed_at(&self, id: CaptureId) -> Result<Option<i64>> {
        let db = self.inner.db();
        Ok(db
            .query_row(
                "SELECT viewed_at FROM marks WHERE capture = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }
}
