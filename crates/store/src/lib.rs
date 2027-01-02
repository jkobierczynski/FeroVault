// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Content-addressed storage for FeroVault: blobs, pack files, capture
//! manifests, the SQLite index and reference counts.
//!
//! # Layout
//!
//! ```text
//! <root>/store.lock          held while a Store is open
//! <root>/index.sqlite        captures, exchanges, blob locations, refcounts
//! <root>/blobs/ab/<hash>     loose blobs (at least `pack_threshold` bytes stored)
//! <root>/blobs/spool/       bodies being streamed in ([`Spool`]), temporary
//! <root>/packs/<id>.pack     small blobs, appended
//! <root>/captures.log        every capture added and deleted, pins and trash
//! ```
//!
//! # Write order
//!
//! A capture is written in a [`Batch`]: bodies first ([`Batch::put`], or
//! [`Batch::put_spooled`] for a body streamed into a [`Spool`]), then
//! [`Batch::commit`] writes the manifest blob, makes every file durable, and
//! only then records it all in one SQLite transaction. The index never
//! points at data that is not on disk. A crash before the commit leaves
//! only unreferenced files, which [`Store::gc`] removes.
//!
//! Deleting a capture lowers reference counts in one transaction. Blobs
//! that no capture needs any more are removed from the index; loose files
//! are unlinked straight after, and pack space is reclaimed by
//! [`Store::gc`].
//!
//! # Recovery
//!
//! `captures.log` lists every capture added and deleted (see the `log`
//! module). If `index.sqlite` is lost, opening the store rebuilds it from
//! the log, the manifests and the blob files; [`Store::rebuild_index`]
//! does the same for an index that is damaged.

pub mod cleanup;
mod codec;
mod files;
mod gc;
mod hash;
mod index;
mod log;
mod manifest;
mod marks;
mod read;
mod rebuild;
pub mod space;
mod spool;

#[cfg(test)]
mod crash_tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::Connection;

pub use gc::{GcOptions, GcReport};
pub use hash::{Hash, ParseHashError};
pub use manifest::{Attachment, Exchange, Header, HeaderValue, MANIFEST_VERSION, Manifest};
pub use read::{Blob, BlobReader};
pub use rebuild::RebuildReport;
pub use spool::{Spool, Spooled};

use files::{ActivePack, Location};
use log::{Log, Record};

/// Store errors.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// File system error.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    /// SQLite error.
    #[error("index: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A manifest could not be encoded or decoded.
    #[error("manifest: {0}")]
    Json(#[from] serde_json::Error),
    /// Another process has the store open.
    #[error("the store at {0} is in use by another process")]
    Locked(PathBuf),
    /// No blob with this hash.
    #[error("blob {0} not found")]
    BlobNotFound(Hash),
    /// No capture with this id.
    #[error("capture {0} not found")]
    CaptureNotFound(CaptureId),
    /// A manifest refers to a blob that is neither stored nor in the batch.
    #[error("manifest refers to blob {0}, which is not stored")]
    MissingBlob(Hash),
    /// The input is not acceptable.
    #[error("invalid: {0}")]
    Invalid(String),
    /// Recording into this scope is paused: its quota is full and cleanup
    /// found nothing more it may remove.
    #[error("recording paused: the {0} quota is full")]
    Paused(cleanup::Scope),
    /// Recording is stopped: writing would leave less than the free-space
    /// reserve on the volume.
    #[error("recording stopped: {free} bytes free, the reserve is {reserve} bytes")]
    Reserve {
        /// Available bytes.
        free: u64,
        /// The reserve.
        reserve: u64,
    },
    /// Stored data is damaged or inconsistent.
    #[error("corrupt store: {0}")]
    Corrupt(String),
    /// A simulated crash (tests only).
    #[doc(hidden)]
    #[error("injected crash")]
    Injected,
}

/// Store result.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Identifier of a capture in this store.
pub type CaptureId = i64;

/// Tuning for a store.
#[derive(Clone)]
pub struct StoreOptions {
    /// Blobs with at least this many stored bytes get their own file;
    /// smaller ones go into pack files.
    pub pack_threshold: usize,
    /// A pack file is closed for appends once it reaches this size.
    pub pack_max: u64,
    /// Free space to leave on the volume (see [`space`]). Off by default.
    pub reserve: space::Reserve,
    /// How free space is measured; the operating system's answer when
    /// None. Tests give a stand-in.
    pub probe: Option<space::Probe>,
}

impl std::fmt::Debug for StoreOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreOptions")
            .field("pack_threshold", &self.pack_threshold)
            .field("pack_max", &self.pack_max)
            .field("reserve", &self.reserve)
            .field("probe", &self.probe.as_ref().map(|_| "custom"))
            .finish()
    }
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            pack_threshold: 64 * 1024,
            pack_max: 64 * 1024 * 1024,
            reserve: space::Reserve::Off,
            probe: None,
        }
    }
}

/// A content-addressed store. Cheap to clone; clones share one store.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

struct Inner {
    root: PathBuf,
    opts: StoreOptions,
    db: Mutex<Connection>,
    pack: Mutex<PackWriter>,
    /// Blobs that an open batch is using. Deletion never removes them.
    pins: Mutex<HashMap<Hash, u32>>,
    /// Packs holding entries of open batches. Compaction leaves them alone.
    batch_packs: Mutex<HashMap<u64, u32>>,
    /// The capture log. Locked only while `db` is locked. `None` after a
    /// failed append: the store refuses changes until it is reopened.
    log: Mutex<Option<Log>>,
    rebuilt: Option<RebuildReport>,
    fail: Fail,
    /// Scopes whose recording is paused (see [`cleanup`]).
    paused: Mutex<Vec<cleanup::Scope>>,
    /// Captures replay must not use: in the trash, or deleted since open.
    hidden: std::sync::RwLock<std::collections::HashSet<CaptureId>>,
    /// The free-space reserve.
    space: space::Guard,
    _lock: File,
}

struct PackWriter {
    active: Option<ActivePack>,
    next_id: u64,
}

impl PackWriter {
    /// Append an entry, starting a new pack when needed. Returns the pack,
    /// the entry offset and the pack's new end.
    fn append(
        &mut self,
        root: &Path,
        opts: &StoreOptions,
        h: &Hash,
        enc: &codec::Encoded<'_>,
        raw: u64,
        fail: &Fail,
    ) -> Result<(u64, u64, u64)> {
        if self.active.as_ref().is_none_or(|p| p.len >= opts.pack_max) {
            let id = self.next_id;
            self.next_id += 1;
            self.active = Some(ActivePack::create(root, id)?);
        }
        let p = self.active.as_mut().expect("active pack");
        match p.append(h, enc, raw, fail) {
            Ok(offset) => Ok((p.id, offset, p.len)),
            Err(e) => {
                // Part of the entry may be in the file, so later offsets
                // would be wrong. Start a new pack; the torn tail is past
                // the committed length and cut off at the next open.
                self.active = None;
                Err(e)
            }
        }
    }

    /// fsync the given packs.
    fn sync(&self, root: &Path, ids: impl Iterator<Item = u64>) -> Result<()> {
        for id in ids {
            match &self.active {
                Some(p) if p.id == id => p.file.sync_data()?,
                // Windows needs write access to flush a file.
                _ => fs::OpenOptions::new()
                    .write(true)
                    .open(files::pack_path(root, id))?
                    .sync_all()?,
            }
        }
        Ok(())
    }
}

/// One capture as listed in the index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureInfo {
    /// Capture id.
    pub id: CaptureId,
    /// Page URL from the manifest.
    pub page_url: String,
    /// Capture time, milliseconds since the Unix epoch.
    pub captured_at: i64,
    /// Hash of the manifest blob.
    pub manifest: Hash,
}

/// One recorded exchange, as found by URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeRef {
    /// Capture it belongs to.
    pub capture: CaptureId,
    /// Position in the capture's manifest.
    pub seq: u32,
    /// Request method.
    pub method: String,
    /// Request URL.
    pub url: String,
    /// Request body hash.
    pub request_body: Option<Hash>,
    /// Response status.
    pub status: u16,
    /// Response body hash.
    pub response_body: Option<Hash>,
    /// When the capture was taken.
    pub captured_at: i64,
}

/// What a deletion did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Deleted {
    /// Blobs no capture needs any more.
    pub blobs_released: u64,
    /// Stored bytes of those blobs. Loose files are gone at once; pack
    /// space is reclaimed by compaction.
    pub bytes_released: u64,
}

/// Counts for the whole store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Captures.
    pub captures: u64,
    /// Blobs in the index that some capture needs.
    pub blobs: u64,
    /// Their stored (compressed) size.
    pub stored_bytes: u64,
    /// Their size before compression.
    pub raw_bytes: u64,
    /// Blobs in the index that no capture needs.
    pub unreferenced: u64,
    /// Pack bytes that no index entry points at, reclaimable by
    /// [`Store::gc`].
    pub dead_pack_bytes: u64,
}

/// Disk space of a set of captures, as the console shows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sizes {
    /// Stored bytes of everything the captures need.
    pub total: u64,
    /// Stored bytes that deleting the captures would free: blobs that no
    /// other capture uses.
    pub freed_if_deleted: u64,
}

/// Result of [`Store::check`].
#[derive(Clone, Debug, Default)]
pub struct CheckReport {
    /// Captures checked.
    pub captures: u64,
    /// Blobs read and verified.
    pub blobs: u64,
    /// Everything that is wrong. Empty means the store is consistent.
    pub problems: Vec<String>,
}

impl CheckReport {
    /// True when no problem was found.
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty()
    }
}

impl Store {
    /// Open the store at `root`, creating it if needed.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(root, StoreOptions::default())
    }

    /// Open with explicit options.
    pub fn open_with(root: impl AsRef<Path>, opts: StoreOptions) -> Result<Self> {
        Self::open_inner(root.as_ref(), opts, Fail::default(), false)
    }

    /// Set the index aside as `index.sqlite.old` and build a new one from
    /// the capture log, the manifests and the blob files. Use it when the
    /// index is damaged. [`Store::rebuild_report`] says what was found.
    pub fn rebuild_index(root: impl AsRef<Path>, opts: StoreOptions) -> Result<Self> {
        Self::open_inner(root.as_ref(), opts, Fail::default(), true)
    }

    fn open_inner(
        root: &Path,
        opts: StoreOptions,
        fail: Fail,
        force_rebuild: bool,
    ) -> Result<Self> {
        if opts.pack_threshold == 0 || opts.pack_max <= files::PACK_MAGIC.len() as u64 {
            return Err(Error::Invalid("pack sizes too small".into()));
        }
        fs::create_dir_all(root.join("blobs"))?;
        fs::create_dir_all(root.join("packs"))?;
        let lock = File::create(root.join("store.lock"))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(Error::Locked(root.to_path_buf())),
            Err(fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        let index_path = root.join("index.sqlite");
        if force_rebuild {
            for ext in ["", "-wal", "-shm"] {
                let from = PathBuf::from(format!("{}{ext}", index_path.display()));
                let to = PathBuf::from(format!("{}.old{ext}", index_path.display()));
                let _ = fs::remove_file(&to);
                if from.exists() {
                    fs::rename(&from, &to)?;
                }
            }
        }
        let have_index = fs::metadata(&index_path).is_ok_and(|m| m.len() > 0);
        let mut rebuilt = None;
        let db = if have_index {
            let db = index::open(&index_path)?;
            // Fail points are for the operations tests drive, not recovery.
            reconcile_log(root, &db, &Fail::default())?;
            db
        } else {
            for ext in ["", "-wal", "-shm", "-journal"] {
                let p = PathBuf::from(format!("{}{ext}", index_path.display()));
                if p.exists() {
                    fs::remove_file(p)?;
                }
            }
            if log::path(root).exists() {
                rebuilt = Some(rebuild::rebuild(root)?);
            } else {
                if has_data(root)? {
                    return Err(Error::Corrupt(
                        "the index and the capture log are both missing, but blob files exist"
                            .into(),
                    ));
                }
                log::rewrite(
                    root,
                    1,
                    &BTreeMap::new(),
                    &log::Marks::default(),
                    None,
                    &Fail::default(),
                )?;
                rebuild::rebuild(root)?;
            }
            index::open(&index_path)?
        };
        let pack = recover_packs(root, &db, &opts)?;
        remove_temp_files(&root.join("blobs"))?;
        let log = Log::open(root)?;
        let guard = space::Guard::new(
            opts.reserve,
            opts.probe.clone().unwrap_or_else(space::system_probe),
        );
        let store = Self {
            inner: Arc::new(Inner {
                root: root.to_path_buf(),
                opts,
                db: Mutex::new(db),
                pack: Mutex::new(pack),
                pins: Mutex::new(HashMap::new()),
                batch_packs: Mutex::new(HashMap::new()),
                log: Mutex::new(Some(log)),
                rebuilt,
                fail,
                paused: Mutex::new(Vec::new()),
                hidden: Default::default(),
                space: guard,
                _lock: lock,
            }),
        };
        // An index from before cleanup (schema 2) learns each capture's
        // rule, collection and page document from its manifest.
        store.fill_meta()?;
        let trashed: Vec<CaptureId> = store.trashed()?.iter().map(|(c, _)| c.id).collect();
        store
            .inner
            .hidden
            .write()
            .expect("hidden lock")
            .extend(trashed);
        Ok(store)
    }

    /// The directory the store lives in.
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    /// What the index rebuild found, if this open rebuilt the index.
    pub fn rebuild_report(&self) -> Option<&RebuildReport> {
        self.inner.rebuilt.as_ref()
    }

    /// Start writing a capture.
    pub fn batch(&self) -> Batch {
        Batch {
            inner: self.inner.clone(),
            staged: HashMap::new(),
            pinned: Vec::new(),
            packs: BTreeMap::new(),
            dirs: BTreeSet::new(),
        }
    }

    /// Start a streaming blob write, for a body that may be too large to
    /// hold in memory. Store the result with [`Batch::put_spooled`].
    pub fn spool(&self) -> Spool {
        Spool::new(self.inner.clone())
    }

    /// The free-space reserve: free bytes, the reserve, and whether
    /// recording may go on. Looks at the volume now.
    pub fn space(&self) -> Result<space::Space> {
        self.inner.space.space(&self.inner.root)
    }

    /// Whether recording may go on. No system call while it may; once the
    /// reserve stopped it, a look at the volume at most once a second, so
    /// recording starts again by itself when room is made.
    pub fn recording(&self) -> bool {
        self.inner.space.recording(&self.inner.root)
    }

    /// Open a blob for reading in pieces (see [`Blob`]). Small blobs are
    /// read and verified in memory; large ones stream from their file.
    pub fn open_blob(&self, h: &Hash) -> Result<Blob> {
        let locate = || {
            let db = self.inner.db();
            index::blob_location(&db, h)
        };
        let mut loc = locate()?;
        loop {
            let r = match loc {
                None => return Err(Error::BlobNotFound(*h)),
                Some(Location::Loose) => read::open_loose(&self.inner.root, h)
                    .map(|(f, codec, len)| Blob::loose(*h, f, codec, len)),
                Some(Location::Pack { id, offset }) => {
                    files::read_packed(&self.inner.root, h, id, offset).map(|v| Blob::memory(*h, v))
                }
            };
            // As in `get`: compaction may have moved the blob meanwhile.
            if let Err(Error::Corrupt(_)) = r {
                let now = locate()?;
                if now != loc {
                    loc = now;
                    continue;
                }
            }
            return r;
        }
    }

    /// Read a blob and check it against its hash.
    pub fn get(&self, h: &Hash) -> Result<Vec<u8>> {
        let locate = || {
            let db = self.inner.db();
            index::blob_location(&db, h)
        };
        let mut loc = locate()?;
        loop {
            let r = match loc {
                None => return Err(Error::BlobNotFound(*h)),
                Some(Location::Loose) => files::read_loose(&self.inner.root, h),
                Some(Location::Pack { id, offset }) => {
                    files::read_packed(&self.inner.root, h, id, offset)
                }
            };
            // Compaction may have moved the blob between the lookup and the
            // read. Try again only if the index now says something else.
            if let Err(Error::Corrupt(_)) = r {
                let now = locate()?;
                if now != loc {
                    loc = now;
                    continue;
                }
            }
            return r;
        }
    }

    /// True if the index has the blob.
    pub fn contains(&self, h: &Hash) -> Result<bool> {
        self.inner.db_has(h)
    }

    /// A capture's manifest.
    pub fn manifest(&self, id: CaptureId) -> Result<Manifest> {
        let info = self.capture(id)?;
        Manifest::from_bytes(&self.get(&info.manifest)?)
    }

    /// A capture's index entry.
    pub fn capture(&self, id: CaptureId) -> Result<CaptureInfo> {
        let db = self.inner.db();
        index::capture(&db, id)?.ok_or(Error::CaptureNotFound(id))
    }

    /// All captures outside the trash, oldest first.
    pub fn captures(&self) -> Result<Vec<CaptureInfo>> {
        let db = self.inner.db();
        index::listed(&db)
    }

    /// One page of captures outside the trash, newest first: at most
    /// `limit`, with ids below `before` (for the next page, the last id of
    /// this one), and page URLs starting with `prefix`. Each page is one
    /// index query, however large the store.
    pub fn captures_page(
        &self,
        before: Option<CaptureId>,
        prefix: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CaptureInfo>> {
        let db = self.inner.db();
        index::listed_page(&db, before, prefix, limit)
    }

    /// Recorded exchanges for exactly this method and URL, newest first.
    pub fn find(&self, method: &str, url: &str) -> Result<Vec<ExchangeRef>> {
        let db = self.inner.db();
        index::find(&db, method, url)
    }

    /// Delete a capture. Blobs it shared with other captures stay.
    pub fn delete(&self, id: CaptureId) -> Result<Deleted> {
        let inner = &self.inner;
        inner.fail.check(FailPoint::Poisoned)?;
        let mut db = inner.db();
        let mut log = inner.log.lock().expect("log lock");
        let Some(lg) = log.as_mut() else {
            return Err(log_broken());
        };
        let tx = db.transaction()?;
        if index::capture(&tx, id)?.is_none() {
            return Err(Error::CaptureNotFound(id));
        }
        let hashes = index::capture_refs(&tx, id)?;
        index::delete_capture(&tx, id)?;
        let mut out = Deleted::default();
        let mut unlink = Vec::new();
        {
            // A batch pins a blob before it looks in the index, and the
            // index is locked here, so a blob is either pinned already or
            // its batch will find it gone and write it again.
            let pins = inner.pins.lock().expect("pins lock");
            for h in hashes {
                let (refs, loc, stored) = index::release(&tx, &h)?;
                if refs > 0 || pins.contains_key(&h) {
                    continue;
                }
                index::forget_blob(&tx, &h)?;
                out.blobs_released += 1;
                out.bytes_released += stored;
                if loc == Location::Loose {
                    unlink.push(h);
                }
            }
        }
        index::log_next(&tx, Record::Del { id })?;
        inner.fail.check(FailPoint::DeleteBeforeCommit)?;
        tx.commit()?;
        inner.fail.check(FailPoint::DeleteAfterCommit)?;
        if let Err(e) = lg.append(Record::Del { id }, &inner.fail) {
            *log = None;
            return Err(e);
        }
        drop(log);
        inner.hidden.write().expect("hidden lock").insert(id);
        inner.fail.check(FailPoint::DeleteAfterLog)?;
        // Still holding the index lock: no batch can decide to reuse these
        // files while they are being removed. A file that cannot be removed
        // is left as an orphan for garbage collection.
        for h in unlink {
            let _ = fs::remove_file(files::loose_path(&inner.root, &h));
        }
        drop(db);
        Ok(out)
    }

    /// Totals for the whole store.
    pub fn stats(&self) -> Result<Stats> {
        let db = self.inner.db();
        let mut s = index::stats(&db)?;
        s.dead_pack_bytes = index::pack_usage(&db)?
            .into_iter()
            .map(|(_, committed, live)| {
                committed.saturating_sub(files::PACK_MAGIC.len() as u64 + live)
            })
            .sum();
        Ok(s)
    }

    /// Total size of a set of captures, and what deleting all of them would
    /// free. Deleting them and then running [`Store::gc`] frees exactly
    /// `freed_if_deleted` bytes, unless other captures change meanwhile.
    pub fn sizes(&self, ids: &[CaptureId]) -> Result<Sizes> {
        let db = self.inner.db();
        let mut uses: HashMap<Hash, u64> = HashMap::new();
        let ids: BTreeSet<CaptureId> = ids.iter().copied().collect();
        for &id in &ids {
            if index::capture(&db, id)?.is_none() {
                return Err(Error::CaptureNotFound(id));
            }
            for h in index::capture_refs(&db, id)? {
                *uses.entry(h).or_default() += 1;
            }
        }
        let hashes: Vec<Hash> = uses.keys().copied().collect();
        let rows = index::blob_rows(&db, &hashes)?;
        let pins = self.inner.pins.lock().expect("pins lock");
        let mut s = Sizes::default();
        for r in rows {
            s.total += r.stored;
            if r.refcount == uses[&r.hash] && !pins.contains_key(&r.hash) {
                s.freed_if_deleted += r.stored;
            }
        }
        Ok(s)
    }

    /// The index content that does not depend on where blobs are stored,
    /// for comparing an index with its rebuild.
    #[doc(hidden)]
    pub fn logical_dump(&self) -> Result<Vec<String>> {
        let db = self.inner.db();
        index::logical_dump(&db)
    }

    /// Read every capture and every blob, and compare reference counts with
    /// what the captures actually use. Slow: it reads all data.
    pub fn check(&self) -> Result<CheckReport> {
        let mut r = CheckReport::default();
        let (captures, blobs, packs) = {
            let db = self.inner.db();
            let _log = self.inner.log.lock().expect("log lock");
            let state = index::log_state(&db)?;
            match log::read(&self.inner.root) {
                Ok(replay) => {
                    if replay.generation != state.generation || replay.records != state.seq {
                        r.problems.push(format!(
                            "capture log at {}/{}, index expects {}/{}",
                            replay.generation, replay.records, state.generation, state.seq
                        ));
                    }
                    let live = index::live(&db)?;
                    if replay.live != live {
                        r.problems
                            .push("capture log and index list different captures".into());
                    }
                    if replay.marks.of_live(&live) != index::marks(&db)?.of_live(&live) {
                        r.problems
                            .push("capture log and index have different pins or trash".into());
                    }
                }
                Err(e) => r.problems.push(format!("capture log: {e}")),
            }
            (
                index::captures(&db)?,
                index::all_blobs(&db)?,
                index::packs(&db)?,
            )
        };
        let mut want: HashMap<Hash, u64> = HashMap::new();
        for c in &captures {
            r.captures += 1;
            let m = match self.get(&c.manifest).and_then(|b| Manifest::from_bytes(&b)) {
                Ok(m) => m,
                Err(e) => {
                    r.problems.push(format!("capture {}: manifest: {e}", c.id));
                    continue;
                }
            };
            if m.page_url != c.page_url || m.captured_at != c.captured_at {
                r.problems
                    .push(format!("capture {}: index differs from manifest", c.id));
            }
            let mut uses = m.blobs();
            uses.push(c.manifest);
            uses.sort();
            uses.dedup();
            let (refs, n) = {
                let db = self.inner.db();
                (
                    index::capture_refs(&db, c.id)?,
                    index::exchange_count(&db, c.id)?,
                )
            };
            if refs != uses {
                r.problems
                    .push(format!("capture {}: references differ from manifest", c.id));
            }
            if n != m.exchanges.len() as u64 {
                r.problems.push(format!(
                    "capture {}: {n} exchanges indexed, {} in manifest",
                    c.id,
                    m.exchanges.len()
                ));
            }
            for h in uses {
                *want.entry(h).or_default() += 1;
            }
        }
        for (h, refs) in &blobs {
            r.blobs += 1;
            if let Err(e) = self.get(h) {
                r.problems.push(format!("blob {h}: {e}"));
            }
            let expected = want.remove(h).unwrap_or(0);
            if *refs != expected {
                r.problems
                    .push(format!("blob {h}: refcount {refs}, used by {expected}"));
            }
        }
        for (h, n) in want {
            r.problems
                .push(format!("blob {h}: used by {n} captures but not indexed"));
        }
        for (id, committed) in packs {
            match fs::metadata(files::pack_path(&self.inner.root, id)) {
                Ok(md) if md.len() >= committed => {}
                Ok(md) => r.problems.push(format!(
                    "pack {id}: {} bytes, {committed} committed",
                    md.len()
                )),
                Err(e) => r.problems.push(format!("pack {id}: {e}")),
            }
        }
        Ok(r)
    }
}

impl Inner {
    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().expect("index lock")
    }

    fn db_has(&self, h: &Hash) -> Result<bool> {
        let db = self.db();
        index::blob_exists(&db, h)
    }

    fn pin(&self, h: Hash) {
        *self.pins.lock().expect("pins lock").entry(h).or_default() += 1;
    }

    fn unpin(&self, h: &Hash) {
        let mut pins = self.pins.lock().expect("pins lock");
        if let Some(n) = pins.get_mut(h) {
            *n -= 1;
            if *n == 0 {
                pins.remove(h);
            }
        }
    }
}

/// Writes for one capture. Nothing is visible until [`Batch::commit`];
/// dropping the batch abandons its blobs.
pub struct Batch {
    inner: Arc<Inner>,
    staged: HashMap<Hash, Staged>,
    pinned: Vec<Hash>,
    /// Packs appended to, with the end of this batch's last entry.
    packs: BTreeMap<u64, u64>,
    /// Directories that got new loose files.
    dirs: BTreeSet<PathBuf>,
}

struct Staged {
    loc: Location,
    stored: u64,
    raw: u64,
    codec: codec::Codec,
}

impl Batch {
    /// Store `data` and return its hash. Content that is already stored is
    /// not written again.
    pub fn put(&mut self, data: &[u8]) -> Result<Hash> {
        let inner = self.inner.clone();
        inner.fail.check(FailPoint::Poisoned)?;
        let h = Hash::of(data);
        if self.staged.contains_key(&h) {
            return Ok(h);
        }
        // Pin first, then look: see `Store::delete`.
        inner.pin(h);
        self.pinned.push(h);
        if inner.db_has(&h)? {
            return Ok(h);
        }
        let enc = codec::encode(data);
        inner.space.room(&inner.root, enc.data.len() as u64)?;
        self.stage(h, &enc, data.len() as u64)?;
        Ok(h)
    }

    /// Store a finished [`Spool`] and return its hash. Content that is
    /// already stored is not written again, and the spool file is removed.
    pub fn put_spooled(&mut self, mut s: Spooled) -> Result<Hash> {
        let inner = self.inner.clone();
        inner.fail.check(FailPoint::Poisoned)?;
        let h = s.hash();
        let Some(path) = s.take_path() else {
            let data = match &mut s.data {
                spool::SpooledData::Memory(v) => std::mem::take(v),
                spool::SpooledData::File(_) => {
                    return Err(Error::Corrupt("spool file already taken".into()));
                }
            };
            return self.put(&data);
        };
        let gone = |r| {
            let _ = fs::remove_file(&path);
            r
        };
        if self.staged.contains_key(&h) {
            return gone(Ok(h));
        }
        inner.pin(h);
        self.pinned.push(h);
        match inner.db_has(&h) {
            Ok(true) => return gone(Ok(h)),
            Ok(false) => {}
            Err(e) => return gone(Err(e)),
        }
        match files::adopt_spool(
            &inner.root,
            &h,
            &path,
            s.len(),
            inner.opts.pack_threshold,
            &inner.fail,
        )? {
            files::Adopted::Loose { dir, codec, stored } => {
                self.dirs.insert(dir);
                self.staged.insert(
                    h,
                    Staged {
                        loc: Location::Loose,
                        stored: files::loose_stored_len(stored as usize),
                        raw: s.len(),
                        codec,
                    },
                );
            }
            files::Adopted::Small(enc) => self.stage(h, &enc, s.len())?,
        }
        Ok(h)
    }

    /// Write an encoded blob to a loose file or a pack and stage it.
    fn stage(&mut self, h: Hash, enc: &codec::Encoded<'_>, raw: u64) -> Result<()> {
        let inner = self.inner.clone();
        let (loc, stored) = if enc.data.len() >= inner.opts.pack_threshold {
            let dir = files::write_loose(&inner.root, &h, enc, raw, &inner.fail)?;
            self.dirs.insert(dir);
            (Location::Loose, files::loose_stored_len(enc.data.len()))
        } else {
            let mut w = inner.pack.lock().expect("pack lock");
            let (id, offset, end) =
                w.append(&inner.root, &inner.opts, &h, enc, raw, &inner.fail)?;
            if !self.packs.contains_key(&id) {
                *inner
                    .batch_packs
                    .lock()
                    .expect("batch packs lock")
                    .entry(id)
                    .or_default() += 1;
            }
            let e = self.packs.entry(id).or_default();
            *e = (*e).max(end);
            (Location::Pack { id, offset }, end - offset)
        };
        self.staged.insert(
            h,
            Staged {
                loc,
                stored,
                raw,
                codec: enc.codec,
            },
        );
        Ok(())
    }

    /// Write the manifest, make everything durable and record the capture.
    pub fn commit(mut self, manifest: &Manifest) -> Result<CaptureId> {
        if let Some(s) = cleanup::paused_for(
            &self.inner.paused.lock().expect("paused lock"),
            manifest.rule.as_deref(),
            manifest.collection.as_deref(),
        ) {
            return Err(Error::Paused(s));
        }
        // The index and the capture log grow too; a blob already stored
        // writes nothing new, so this is the last look.
        self.inner.space.room(&self.inner.root, 64 << 10)?;
        let bytes = manifest.to_bytes()?;
        let mh = self.put(&bytes)?;
        let inner = self.inner.clone();
        self.sync()?;
        inner.fail.check(FailPoint::Synced)?;

        let mut uses = manifest.blobs();
        uses.push(mh);
        uses.sort();
        uses.dedup();

        let mut db = inner.db();
        let mut log = inner.log.lock().expect("log lock");
        let Some(lg) = log.as_mut() else {
            return Err(log_broken());
        };
        let tx = db.transaction()?;
        for (h, s) in &self.staged {
            index::insert_blob(&tx, h, s.loc, s.stored, s.raw, s.codec as u8)?;
        }
        for (id, end) in &self.packs {
            index::pack_committed(&tx, *id, *end)?;
        }
        for h in &uses {
            if !index::blob_exists(&tx, h)? {
                return Err(Error::MissingBlob(*h));
            }
        }
        let id = index::insert_capture(&tx, None, manifest, &mh, &uses)?;
        let rec = Record::Add { id, manifest: mh };
        index::log_next(&tx, rec)?;
        inner.fail.check(FailPoint::BeforeCommit)?;
        tx.commit()?;
        inner.fail.check(FailPoint::AfterCommit)?;
        if let Err(e) = lg.append(rec, &inner.fail) {
            *log = None;
            return Err(e);
        }
        drop(log);
        drop(db);
        inner.fail.check(FailPoint::AfterLog)?;
        Ok(id)
    }

    fn sync(&self) -> Result<()> {
        let inner = &self.inner;
        if !self.packs.is_empty() {
            let w = inner.pack.lock().expect("pack lock");
            w.sync(&inner.root, self.packs.keys().copied())?;
        }
        for d in &self.dirs {
            files::sync_dir(d)?;
        }
        Ok(())
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        for h in &self.pinned {
            self.inner.unpin(h);
        }
        let mut bp = self.inner.batch_packs.lock().expect("batch packs lock");
        for id in self.packs.keys() {
            if let Some(n) = bp.get_mut(id) {
                *n -= 1;
                if *n == 0 {
                    bp.remove(id);
                }
            }
        }
    }
}

fn log_broken() -> Error {
    Error::Corrupt("writing the capture log failed earlier; reopen the store".into())
}

/// Bring the capture log in line with the index after a crash.
fn reconcile_log(root: &Path, db: &Connection, fail: &Fail) -> Result<()> {
    let st = index::log_state(db)?;
    if !log::path(root).exists() {
        // A store from before the log existed, or a lost log.
        let live = index::live(db)?;
        let generation = st.generation + 1;
        let seq = log::rewrite(
            root,
            generation,
            &live,
            &index::marks(db)?,
            index::max_id(db)?,
            fail,
        )?;
        return index::set_log_state(
            db,
            index::LogState {
                generation,
                seq,
                pending: None,
            },
        );
    }
    let mut replay = log::read(root)?;
    if replay.generation == st.generation + 1 {
        // Compaction rewrote the log and crashed before telling the index.
        return index::set_log_state(
            db,
            index::LogState {
                generation: replay.generation,
                seq: replay.records,
                pending: None,
            },
        );
    }
    if replay.generation != st.generation {
        return Err(Error::Corrupt(format!(
            "capture log generation {} does not match the index ({})",
            replay.generation, st.generation
        )));
    }
    if replay.records + 1 == st.seq
        && let Some(rec) = st.pending
    {
        // Crashed between the index commit and the log append.
        Log::open(root)?.append(rec, fail)?;
        replay.apply(rec);
    } else if replay.records != st.seq {
        return Err(Error::Corrupt(format!(
            "capture log has {} records, the index expects {}",
            replay.records, st.seq
        )));
    }
    let live = index::live(db)?;
    if replay.live != live {
        return Err(Error::Corrupt(
            "capture log and index list different captures; use Store::rebuild_index".into(),
        ));
    }
    if replay.version < 2 {
        // A version-1 log cannot hold pins or the trash: write it again as
        // version 2 with what the index has, before anything is appended.
        let generation = st.generation + 1;
        let seq = log::rewrite(
            root,
            generation,
            &live,
            &index::marks(db)?,
            index::max_id(db)?,
            fail,
        )?;
        return index::set_log_state(
            db,
            index::LogState {
                generation,
                seq,
                pending: None,
            },
        );
    }
    if replay.marks.of_live(&live) != index::marks(db)?.of_live(&live) {
        return Err(Error::Corrupt(
            "capture log and index have different pins or trash; use Store::rebuild_index".into(),
        ));
    }
    Ok(())
}

/// True if there are blob or pack files.
fn has_data(root: &Path) -> Result<bool> {
    if !files::list_loose(root)?.is_empty() {
        return Ok(true);
    }
    Ok(fs::read_dir(root.join("packs"))?.next().is_some())
}

/// Make the pack files match the index after a crash, and pick the pack to
/// append to.
fn recover_packs(root: &Path, db: &Connection, opts: &StoreOptions) -> Result<PackWriter> {
    let rows = index::packs(db)?;
    let known: BTreeMap<u64, u64> = rows.iter().copied().collect();
    let mut max_id = rows.iter().map(|r| r.0).max().unwrap_or(0);
    for entry in fs::read_dir(root.join("packs"))? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(files::pack_id) else {
            continue;
        };
        max_id = max_id.max(id);
        match known.get(&id) {
            // Nothing in it was ever committed.
            None => fs::remove_file(entry.path())?,
            Some(&committed) => {
                if entry.metadata()?.len() > committed {
                    // An uncommitted or torn tail.
                    let f = fs::OpenOptions::new().write(true).open(entry.path())?;
                    f.set_len(committed)?;
                    f.sync_all()?;
                }
            }
        }
    }
    let active = match rows.last() {
        Some(&(id, len)) if len < opts.pack_max && files::pack_path(root, id).exists() => {
            Some(ActivePack::reopen(root, id, len)?)
        }
        _ => None,
    };
    Ok(PackWriter {
        active,
        next_id: max_id + 1,
    })
}

/// Remove temporary files left by an interrupted loose write.
fn remove_temp_files(blobs: &Path) -> Result<()> {
    for dir in fs::read_dir(blobs)? {
        let dir = dir?;
        if !dir.file_type()?.is_dir() {
            continue;
        }
        for f in fs::read_dir(dir.path())? {
            let f = f?;
            if f.file_name().to_string_lossy().contains(".tmp-") {
                fs::remove_file(f.path())?;
            }
        }
    }
    Ok(())
}

/// Places where tests can simulate a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailPoint {
    /// Any operation after an earlier crash.
    Poisoned,
    /// Loose blob written to its temporary file.
    LooseTmpWritten,
    /// Loose blob renamed into place.
    LooseRenamed,
    /// Appending to a pack (the crash tears the write).
    PackAppend,
    /// All files of a batch synced.
    Synced,
    /// Index transaction built, not committed.
    BeforeCommit,
    /// Index transaction committed.
    AfterCommit,
    /// Deletion built, not committed.
    DeleteBeforeCommit,
    /// Deletion committed, not yet in the capture log.
    DeleteAfterCommit,
    /// Deletion in the capture log, files not yet removed.
    DeleteAfterLog,
    /// A pin or trash change built, not committed.
    MarkBeforeCommit,
    /// A pin or trash change committed, not yet in the capture log.
    MarkAfterCommit,
    /// Capture committed and in the capture log.
    AfterLog,
    /// Appending to the capture log (the crash tears the write).
    LogAppend,
    /// New capture log written to its temporary file.
    LogTmpWritten,
    /// New capture log renamed into place, index not yet told.
    LogRenamed,
    /// GC: unreferenced rows chosen, not committed.
    GcBeforeCommit,
    /// GC: rows removed, files not yet.
    GcAfterCommit,
    /// Compaction: live entries copied and synced, index not yet updated.
    RepackCopied,
    /// Compaction: index updated, old pack not yet removed.
    RepackCommitted,
}

type FailHook = Box<dyn Fn(FailPoint) -> bool + Send + Sync>;

/// Crash simulation for tests. Without a hook it does nothing.
#[derive(Default)]
pub(crate) struct Fail {
    hook: Option<FailHook>,
    crashed: std::sync::atomic::AtomicBool,
}

impl Fail {
    /// True if the hook wants a crash here. After a crash, always true.
    pub(crate) fn hit(&self, p: FailPoint) -> bool {
        use std::sync::atomic::Ordering;
        let Some(hook) = &self.hook else {
            return false;
        };
        if self.crashed.load(Ordering::SeqCst) {
            return true;
        }
        if p != FailPoint::Poisoned && hook(p) {
            self.crashed.store(true, Ordering::SeqCst);
            return true;
        }
        false
    }

    pub(crate) fn check(&self, p: FailPoint) -> Result<()> {
        if self.hit(p) {
            Err(Error::Injected)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
impl Store {
    fn open_failing(
        root: &Path,
        opts: StoreOptions,
        hook: impl Fn(FailPoint) -> bool + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::open_inner(
            root,
            opts,
            Fail {
                hook: Some(Box::new(hook)),
                crashed: Default::default(),
            },
            false,
        )
    }
}
