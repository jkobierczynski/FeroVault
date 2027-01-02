// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Streaming blob writes, for bodies too large to hold in memory.
//!
//! A [`Spool`] takes the body in pieces and hashes it as it goes. Up to
//! `pack_threshold` bytes stay in memory; after that, everything goes to a
//! temporary file under `blobs/spool/`, with room left for the loose-blob
//! header. [`Batch::put_spooled`](crate::Batch::put_spooled) then turns the
//! file into a loose blob: it writes the header and renames the file into
//! place, or writes a compressed copy if that saves at least 10%. Memory use
//! stays at the pack threshold plus a fixed buffer, whatever the body size.
//!
//! A spool file that is never stored is removed when its [`Spooled`] is
//! dropped, and any left by a crash are removed when the store opens (their
//! names contain `.tmp-`).

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{Hash, Inner, Result, files};

/// Bytes read from a spool file to decide whether it is worth compressing.
pub(crate) const SAMPLE: usize = 1 << 20;
/// Write buffer for spool files.
const WRITE_BUF: usize = 64 << 10;

/// A blob being written in pieces. Get one from
/// [`Store::spool`](crate::Store::spool).
pub struct Spool {
    pub(crate) inner: Arc<Inner>,
    mem: Vec<u8>,
    file: Option<(BufWriter<File>, PathBuf)>,
    hasher: blake3::Hasher,
    len: u64,
}

/// A finished spool: its content hash and where the bytes are. Store it
/// with [`Batch::put_spooled`](crate::Batch::put_spooled).
pub struct Spooled {
    pub(crate) hash: Hash,
    pub(crate) len: u64,
    pub(crate) data: SpooledData,
}

pub(crate) enum SpooledData {
    Memory(Vec<u8>),
    /// The file holds `files::LOOSE_HEADER` reserved bytes, then the body.
    File(Option<PathBuf>),
}

impl std::fmt::Debug for Spooled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let on_disk = matches!(self.data, SpooledData::File(_));
        f.debug_struct("Spooled")
            .field("hash", &self.hash)
            .field("len", &self.len)
            .field("on_disk", &on_disk)
            .finish()
    }
}

impl Spool {
    pub(crate) fn new(inner: Arc<Inner>) -> Self {
        Self {
            inner,
            mem: Vec::new(),
            file: None,
            hasher: blake3::Hasher::new(),
            len: 0,
        }
    }

    /// Bytes written so far.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// True if nothing was written.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// True once the spool has moved to a file.
    pub fn on_disk(&self) -> bool {
        self.file.is_some()
    }

    /// Append `data`.
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.file.is_some() || self.mem.len() + data.len() > self.inner.opts.pack_threshold {
            // Bytes that go to disk must fit above the reserve.
            self.inner.space.room(&self.inner.root, data.len() as u64)?;
        }
        self.hasher.update(data);
        self.len += data.len() as u64;
        if let Some((f, _)) = &mut self.file {
            f.write_all(data)?;
            return Ok(());
        }
        if self.mem.len() + data.len() <= self.inner.opts.pack_threshold {
            self.mem.extend_from_slice(data);
            return Ok(());
        }
        let path = spool_path(&self.inner.root)?;
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        let mut w = BufWriter::with_capacity(WRITE_BUF, file);
        let r = (|| {
            w.write_all(&[0u8; files::LOOSE_HEADER as usize])?;
            w.write_all(&self.mem)?;
            w.write_all(data)
        })();
        // Keep the path even on failure, so drop removes the file.
        self.file = Some((w, path));
        r?;
        self.mem = Vec::new();
        Ok(())
    }

    /// Finish writing. The bytes are not in the store yet.
    pub fn finish(mut self) -> Result<Spooled> {
        let hash = Hash::from_bytes(*self.hasher.finalize().as_bytes());
        let data = match self.file.take() {
            None => SpooledData::Memory(std::mem::take(&mut self.mem)),
            Some((w, path)) => {
                if let Err(e) = w.into_inner() {
                    let _ = fs::remove_file(&path);
                    return Err(e.into_error().into());
                }
                SpooledData::File(Some(path))
            }
        };
        Ok(Spooled {
            hash,
            len: self.len,
            data,
        })
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        if let Some((w, path)) = self.file.take() {
            drop(w);
            let _ = fs::remove_file(path);
        }
    }
}

impl Spooled {
    /// The content hash.
    pub fn hash(&self) -> Hash {
        self.hash
    }

    /// The length in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// True if the body is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// True if the bytes are in a spool file, not in memory.
    pub fn on_disk(&self) -> bool {
        matches!(self.data, SpooledData::File(_))
    }

    /// The first `n` bytes (fewer if the body is shorter).
    pub fn head(&self, n: usize) -> Result<Vec<u8>> {
        match &self.data {
            SpooledData::Memory(v) => Ok(v[..v.len().min(n)].to_vec()),
            SpooledData::File(path) => {
                let path = path.as_ref().expect("spool file present");
                let mut f = File::open(path)?;
                f.seek(SeekFrom::Start(files::LOOSE_HEADER))?;
                let mut out = Vec::new();
                f.take(n as u64).read_to_end(&mut out)?;
                Ok(out)
            }
        }
    }

    /// Take the spool file's path; the caller now owns the file.
    pub(crate) fn take_path(&mut self) -> Option<PathBuf> {
        match &mut self.data {
            SpooledData::File(p) => p.take(),
            SpooledData::Memory(_) => None,
        }
    }
}

impl Drop for Spooled {
    fn drop(&mut self) {
        if let Some(p) = self.take_path() {
            let _ = fs::remove_file(p);
        }
    }
}

fn spool_path(root: &std::path::Path) -> Result<PathBuf> {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = root.join("blobs").join("spool");
    fs::create_dir_all(&dir)?;
    Ok(dir.join(format!(
        "{}-{}.tmp-spool",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )))
}
