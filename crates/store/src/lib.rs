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
//! <root>/packs/<id>.pack     small blobs, appended
//! ```
//!
//! # Write order
//!
//! A capture is written in a [`Batch`]: bodies first ([`Batch::put`]), then
//! [`Batch::commit`] writes the manifest blob, makes every file durable, and
//! only then records it all in one SQLite transaction. The index never
//! points at data that is not on disk. A crash before the commit leaves
//! only unreferenced files, which garbage collection (step 1b) removes.
//!
//! Deleting a capture lowers reference counts in one transaction. Blobs
//! that no capture needs any more are removed from the index; loose files
//! are unlinked straight after, and pack space is reclaimed by compaction
//! (step 1b).

mod codec;
mod files;
mod hash;
mod index;
mod manifest;

#[cfg(test)]
mod crash_tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::Connection;

pub use hash::{Hash, ParseHashError};
pub use manifest::{Attachment, Exchange, Header, HeaderValue, MANIFEST_VERSION, Manifest};

use files::{ActivePack, Location};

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
#[derive(Clone, Debug)]
pub struct StoreOptions {
    /// Blobs with at least this many stored bytes get their own file;
    /// smaller ones go into pack files.
    pub pack_threshold: usize,
    /// A pack file is closed for appends once it reaches this size.
    pub pack_max: u64,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            pack_threshold: 64 * 1024,
            pack_max: 64 * 1024 * 1024,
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
    fail: Fail,
    _lock: File,
}

struct PackWriter {
    active: Option<ActivePack>,
    next_id: u64,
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
        Self::open_inner(root.as_ref(), opts, Fail::default())
    }

    fn open_inner(root: &Path, opts: StoreOptions, fail: Fail) -> Result<Self> {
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
        let db = index::open(&root.join("index.sqlite"))?;
        let pack = recover_packs(root, &db, &opts)?;
        remove_temp_files(&root.join("blobs"))?;
        Ok(Self {
            inner: Arc::new(Inner {
                root: root.to_path_buf(),
                opts,
                db: Mutex::new(db),
                pack: Mutex::new(pack),
                pins: Mutex::new(HashMap::new()),
                fail,
                _lock: lock,
            }),
        })
    }

    /// The directory the store lives in.
    pub fn root(&self) -> &Path {
        &self.inner.root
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

    /// Read a blob and check it against its hash.
    pub fn get(&self, h: &Hash) -> Result<Vec<u8>> {
        let loc = {
            let db = self.inner.db();
            index::blob_location(&db, h)?
        };
        match loc {
            None => Err(Error::BlobNotFound(*h)),
            Some(Location::Loose) => files::read_loose(&self.inner.root, h),
            Some(Location::Pack { id, offset }) => {
                files::read_packed(&self.inner.root, h, id, offset)
            }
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

    /// All captures, oldest first.
    pub fn captures(&self) -> Result<Vec<CaptureInfo>> {
        let db = self.inner.db();
        index::captures(&db)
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
        inner.fail.check(FailPoint::DeleteBeforeCommit)?;
        tx.commit()?;
        inner.fail.check(FailPoint::DeleteAfterCommit)?;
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
        index::stats(&db)
    }

    /// Read every capture and every blob, and compare reference counts with
    /// what the captures actually use. Slow: it reads all data.
    pub fn check(&self) -> Result<CheckReport> {
        let mut r = CheckReport::default();
        let (captures, blobs, packs) = {
            let db = self.inner.db();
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
        let raw = data.len() as u64;
        let (loc, stored) = if enc.data.len() >= inner.opts.pack_threshold {
            let dir = files::write_loose(&inner.root, &h, &enc, raw, &inner.fail)?;
            self.dirs.insert(dir);
            (Location::Loose, files::loose_stored_len(enc.data.len()))
        } else {
            let mut w = inner.pack.lock().expect("pack lock");
            let full = w
                .active
                .as_ref()
                .is_none_or(|p| p.len >= inner.opts.pack_max);
            if full {
                let id = w.next_id;
                w.next_id += 1;
                w.active = Some(ActivePack::create(&inner.root, id)?);
            }
            let p = w.active.as_mut().expect("active pack");
            let offset = match p.append(&h, &enc, raw, &inner.fail) {
                Ok(o) => o,
                Err(e) => {
                    // Part of the entry may be in the file, so later offsets
                    // would be wrong. Start a new pack; the torn tail is
                    // past the committed length and cut off at next open.
                    w.active = None;
                    return Err(e);
                }
            };
            let end = p.len;
            let id = p.id;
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
        Ok(h)
    }

    /// Write the manifest, make everything durable and record the capture.
    pub fn commit(mut self, manifest: &Manifest) -> Result<CaptureId> {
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
        let id = index::insert_capture(&tx, manifest, &mh, &uses)?;
        inner.fail.check(FailPoint::BeforeCommit)?;
        tx.commit()?;
        drop(db);
        inner.fail.check(FailPoint::AfterCommit)?;
        Ok(id)
    }

    fn sync(&self) -> Result<()> {
        let inner = &self.inner;
        if !self.packs.is_empty() {
            let w = inner.pack.lock().expect("pack lock");
            for id in self.packs.keys() {
                match &w.active {
                    Some(p) if p.id == *id => p.file.sync_data()?,
                    // Windows needs write access to flush a file.
                    _ => fs::OpenOptions::new()
                        .write(true)
                        .open(files::pack_path(&inner.root, *id))?
                        .sync_all()?,
                }
            }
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
    }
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
    /// Deletion committed, files not yet removed.
    DeleteAfterCommit,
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
        )
    }
}
