// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Blob files on disk: loose files for large blobs, pack files for small
//! ones.
//!
//! Loose blob, `blobs/ab/<hash>`:
//!
//! ```text
//! "FVB1" | codec: u8 | raw_len: u64 LE | data
//! ```
//!
//! Pack file, `packs/<id>.pack`: the header `"FVPACK1\n"`, then entries
//! appended one after another:
//!
//! ```text
//! "FVE1" | hash: [u8; 32] | codec: u8 | raw_len: u64 LE | stored_len: u64 LE | data
//! ```
//!
//! Neither format is trusted on read: the decoded content must hash to the
//! name it was asked for.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::{self, Codec, Encoded};
use crate::{Error, Hash, Result};

const LOOSE_MAGIC: &[u8; 4] = b"FVB1";
pub(crate) const LOOSE_HEADER: u64 = 4 + 1 + 8;
pub(crate) const PACK_MAGIC: &[u8; 8] = b"FVPACK1\n";
const ENTRY_MAGIC: &[u8; 4] = b"FVE1";
pub(crate) const ENTRY_HEADER: u64 = 4 + 32 + 1 + 8 + 8;

/// Where a blob lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Location {
    Loose,
    Pack { id: u64, offset: u64 },
}

pub(crate) fn loose_path(root: &Path, h: &Hash) -> PathBuf {
    let hex = h.to_hex();
    root.join("blobs").join(&hex[..2]).join(hex)
}

pub(crate) fn pack_path(root: &Path, id: u64) -> PathBuf {
    root.join("packs").join(format!("{id:010}.pack"))
}

/// Parse a pack file name back to its id.
pub(crate) fn pack_id(name: &str) -> Option<u64> {
    name.strip_suffix(".pack")?.parse().ok()
}

/// Make a rename or a new file in `dir` durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Write a loose blob: temporary file, fsync, rename. The caller syncs the
/// directory before committing the index.
pub(crate) fn write_loose(
    root: &Path,
    h: &Hash,
    enc: &Encoded<'_>,
    raw_len: u64,
    fail: &crate::Fail,
) -> Result<PathBuf> {
    static TMP: AtomicU64 = AtomicU64::new(0);
    let path = loose_path(root, h);
    let dir = path.parent().expect("blob path has a parent");
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        "{}.tmp-{}-{}",
        h.to_hex(),
        std::process::id(),
        TMP.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = File::create(&tmp)?;
    f.write_all(LOOSE_MAGIC)?;
    f.write_all(&[enc.codec as u8])?;
    f.write_all(&raw_len.to_le_bytes())?;
    f.write_all(&enc.data)?;
    f.sync_all()?;
    drop(f);
    fail.check(crate::FailPoint::LooseTmpWritten)?;
    fs::rename(&tmp, &path)?;
    fail.check(crate::FailPoint::LooseRenamed)?;
    Ok(dir.to_path_buf())
}

/// What became of a spool file.
pub(crate) enum Adopted {
    /// Now the loose blob, in `dir`; `stored` is the data length.
    Loose {
        dir: PathBuf,
        codec: Codec,
        stored: u64,
    },
    /// Compressed so well that it belongs in a pack.
    Small(Encoded<'static>),
}

fn loose_tmp(dir: &Path, h: &Hash) -> PathBuf {
    static TMP: AtomicU64 = AtomicU64::new(0);
    dir.join(format!(
        "{}.tmp-{}-s{}",
        h.to_hex(),
        std::process::id(),
        TMP.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Turn a spool file (`LOOSE_HEADER` reserved bytes, then `raw_len` bytes
/// of content hashing to `h`) into the loose blob for `h`. The spool file
/// is renamed into place with its header filled in, or, if a sample shows
/// zstd saves at least 10%, a compressed copy is written instead. The
/// spool file is gone afterwards, also on error.
pub(crate) fn adopt_spool(
    root: &Path,
    h: &Hash,
    spool: &Path,
    raw_len: u64,
    pack_threshold: usize,
    fail: &crate::Fail,
) -> Result<Adopted> {
    let r = adopt_inner(root, h, spool, raw_len, pack_threshold, fail);
    let _ = fs::remove_file(spool);
    r
}

fn adopt_inner(
    root: &Path,
    h: &Hash,
    spool: &Path,
    raw_len: u64,
    pack_threshold: usize,
    fail: &crate::Fail,
) -> Result<Adopted> {
    let path = loose_path(root, h);
    let dir = path.parent().expect("blob path has a parent").to_path_buf();
    fs::create_dir_all(&dir)?;
    let mut src = OpenOptions::new().read(true).write(true).open(spool)?;
    src.seek(SeekFrom::Start(LOOSE_HEADER))?;
    let mut sample = Vec::new();
    (&mut src)
        .take(crate::spool::SAMPLE as u64)
        .read_to_end(&mut sample)?;
    if codec::encode(&sample).codec == Codec::Zstd {
        let tmp = loose_tmp(&dir, h);
        let r = (|| -> Result<Option<Adopted>> {
            let mut out = std::io::BufWriter::new(File::create(&tmp)?);
            out.write_all(LOOSE_MAGIC)?;
            out.write_all(&[Codec::Zstd as u8])?;
            out.write_all(&raw_len.to_le_bytes())?;
            src.seek(SeekFrom::Start(LOOSE_HEADER))?;
            codec::encode_stream((&mut src).take(raw_len), &mut out)?;
            let f = out.into_inner().map_err(|e| e.into_error())?;
            let stored = f.metadata()?.len() - LOOSE_HEADER;
            if stored * 10 >= raw_len * 9 {
                return Ok(None);
            }
            if stored < pack_threshold as u64 {
                drop(f);
                let mut data = fs::read(&tmp)?;
                data.drain(..LOOSE_HEADER as usize);
                return Ok(Some(Adopted::Small(Encoded {
                    codec: Codec::Zstd,
                    data: std::borrow::Cow::Owned(data),
                })));
            }
            f.sync_all()?;
            drop(f);
            fail.check(crate::FailPoint::LooseTmpWritten)?;
            fs::rename(&tmp, &path)?;
            fail.check(crate::FailPoint::LooseRenamed)?;
            Ok(Some(Adopted::Loose {
                dir: dir.clone(),
                codec: Codec::Zstd,
                stored,
            }))
        })();
        let _ = fs::remove_file(&tmp);
        if let Some(a) = r? {
            return Ok(a);
        }
    }
    src.seek(SeekFrom::Start(0))?;
    src.write_all(LOOSE_MAGIC)?;
    src.write_all(&[Codec::Raw as u8])?;
    src.write_all(&raw_len.to_le_bytes())?;
    src.sync_all()?;
    drop(src);
    fail.check(crate::FailPoint::LooseTmpWritten)?;
    fs::rename(spool, &path)?;
    fail.check(crate::FailPoint::LooseRenamed)?;
    Ok(Adopted::Loose {
        dir,
        codec: Codec::Raw,
        stored: raw_len,
    })
}

/// Read and verify a loose blob.
pub(crate) fn read_loose(root: &Path, h: &Hash) -> Result<Vec<u8>> {
    let path = loose_path(root, h);
    let mut buf = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Corrupt(format!("loose blob {h} is missing")));
        }
        Err(e) => return Err(e.into()),
    };
    if buf.len() < LOOSE_HEADER as usize || &buf[..4] != LOOSE_MAGIC {
        return Err(Error::Corrupt(format!("loose blob {h}: bad header")));
    }
    let codec = Codec::from_u8(buf[4])?;
    let raw_len = u64::from_le_bytes(buf[5..13].try_into().expect("8 bytes"));
    let data = buf.split_off(LOOSE_HEADER as usize);
    verify(h, codec::decode(codec, data, raw_len)?)
}

/// Codec and content length from a loose blob header.
pub(crate) fn parse_loose_header(head: &[u8]) -> Option<(Codec, u64)> {
    if head.len() < LOOSE_HEADER as usize || &head[..4] != LOOSE_MAGIC {
        return None;
    }
    let codec = Codec::from_u8(head[4]).ok()?;
    Some((codec, u64::from_le_bytes(head[5..13].try_into().ok()?)))
}

pub(crate) fn loose_stored_len(stored: usize) -> u64 {
    LOOSE_HEADER + stored as u64
}

fn verify(h: &Hash, data: Vec<u8>) -> Result<Vec<u8>> {
    if Hash::of(&data) != *h {
        return Err(Error::Corrupt(format!(
            "blob {h}: content does not match its hash"
        )));
    }
    Ok(data)
}

/// The pack file currently being appended to.
pub(crate) struct ActivePack {
    pub id: u64,
    pub file: File,
    pub len: u64,
}

impl ActivePack {
    /// Create a new, empty pack file.
    pub(crate) fn create(root: &Path, id: u64) -> Result<Self> {
        let path = pack_path(root, id);
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .append(true)
            .open(&path)?;
        file.write_all(PACK_MAGIC)?;
        sync_dir(path.parent().expect("pack path has a parent"))?;
        Ok(Self {
            id,
            file,
            len: PACK_MAGIC.len() as u64,
        })
    }

    /// Reopen an existing pack whose committed content ends at `len`.
    pub(crate) fn reopen(root: &Path, id: u64, len: u64) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(pack_path(root, id))?;
        Ok(Self { id, file, len })
    }

    /// Append an entry and return its offset. Nothing is synced here; the
    /// batch syncs touched packs before it commits.
    pub(crate) fn append(
        &mut self,
        h: &Hash,
        enc: &Encoded<'_>,
        raw_len: u64,
        fail: &crate::Fail,
    ) -> Result<u64> {
        let mut entry = Vec::with_capacity(ENTRY_HEADER as usize + enc.data.len());
        entry.extend_from_slice(ENTRY_MAGIC);
        entry.extend_from_slice(h.as_bytes());
        entry.push(enc.codec as u8);
        entry.extend_from_slice(&raw_len.to_le_bytes());
        entry.extend_from_slice(&(enc.data.len() as u64).to_le_bytes());
        entry.extend_from_slice(&enc.data);
        if fail.hit(crate::FailPoint::PackAppend) {
            // A torn write: only part of the entry reaches the file.
            self.file.write_all(&entry[..entry.len() / 2])?;
            return Err(Error::Injected);
        }
        let offset = self.len;
        self.file.write_all(&entry)?;
        self.len += entry.len() as u64;
        Ok(offset)
    }
}

/// A packed entry as stored, after checking that it decodes to its hash.
pub(crate) struct RawEntry {
    pub codec: Codec,
    pub raw_len: u64,
    pub data: Vec<u8>,
}

/// Read and verify a packed entry without decoding it for the caller.
pub(crate) fn read_packed_raw(root: &Path, h: &Hash, id: u64, offset: u64) -> Result<RawEntry> {
    let mut f = match File::open(pack_path(root, id)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Corrupt(format!("pack {id} is missing")));
        }
        Err(e) => return Err(e.into()),
    };
    f.seek(SeekFrom::Start(offset))?;
    let mut head = [0u8; ENTRY_HEADER as usize];
    f.read_exact(&mut head)
        .map_err(|_| Error::Corrupt(format!("pack {id}: entry at {offset} is cut off")))?;
    let Some(e) = parse_entry_header(&head) else {
        return Err(Error::Corrupt(format!("pack {id}: no entry at {offset}")));
    };
    if e.hash != *h {
        return Err(Error::Corrupt(format!(
            "pack {id}: no entry for {h} at {offset}"
        )));
    }
    let codec = Codec::from_u8(e.codec)?;
    let mut data =
        vec![0u8; usize::try_from(e.stored).map_err(|_| Error::Corrupt("entry too large".into()))?];
    f.read_exact(&mut data)
        .map_err(|_| Error::Corrupt(format!("pack {id}: entry at {offset} is cut off")))?;
    verify(h, codec::decode(codec, data.clone(), e.raw_len)?)?;
    Ok(RawEntry {
        codec,
        raw_len: e.raw_len,
        data,
    })
}

/// Read and verify a packed blob.
pub(crate) fn read_packed(root: &Path, h: &Hash, id: u64, offset: u64) -> Result<Vec<u8>> {
    let e = read_packed_raw(root, h, id, offset)?;
    codec::decode(e.codec, e.data, e.raw_len)
}

struct EntryHeader {
    hash: Hash,
    codec: u8,
    raw_len: u64,
    stored: u64,
}

fn parse_entry_header(head: &[u8]) -> Option<EntryHeader> {
    if &head[..4] != ENTRY_MAGIC {
        return None;
    }
    Some(EntryHeader {
        hash: Hash::from_slice(&head[4..36])?,
        codec: head[36],
        raw_len: u64::from_le_bytes(head[37..45].try_into().ok()?),
        stored: u64::from_le_bytes(head[45..53].try_into().ok()?),
    })
}

/// An entry found by [`scan_pack`]. Its content is not verified yet.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ScannedEntry {
    pub hash: Hash,
    pub offset: u64,
    /// Header and data.
    pub len: u64,
    pub raw_len: u64,
    pub codec: u8,
}

/// Walk a pack's entry headers. Returns the entries and the end of the
/// last complete one; anything after that is a torn or damaged tail.
pub(crate) fn scan_pack(root: &Path, id: u64) -> Result<(Vec<ScannedEntry>, u64)> {
    let mut f = File::open(pack_path(root, id))?;
    let size = f.metadata()?.len();
    let mut magic = [0u8; PACK_MAGIC.len()];
    if f.read_exact(&mut magic).is_err() || &magic != PACK_MAGIC {
        return Ok((Vec::new(), 0));
    }
    let mut out = Vec::new();
    let mut pos = PACK_MAGIC.len() as u64;
    let mut head = [0u8; ENTRY_HEADER as usize];
    while pos + ENTRY_HEADER <= size {
        f.seek(SeekFrom::Start(pos))?;
        f.read_exact(&mut head)?;
        let Some(e) = parse_entry_header(&head) else {
            break;
        };
        let Some(end) = (pos + ENTRY_HEADER).checked_add(e.stored) else {
            break;
        };
        if end > size {
            break;
        }
        out.push(ScannedEntry {
            hash: e.hash,
            offset: pos,
            len: end - pos,
            raw_len: e.raw_len,
            codec: e.codec,
        });
        pos = end;
    }
    Ok((out, pos))
}

/// Header facts of a loose blob, after reading and verifying it.
pub(crate) fn inspect_loose(root: &Path, h: &Hash) -> Result<(u64, u64, u8)> {
    let path = loose_path(root, h);
    let buf = fs::read(&path)?;
    if buf.len() < LOOSE_HEADER as usize || &buf[..4] != LOOSE_MAGIC {
        return Err(Error::Corrupt(format!("loose blob {h}: bad header")));
    }
    let codec = buf[4];
    let raw_len = u64::from_le_bytes(buf[5..13].try_into().expect("8 bytes"));
    read_loose(root, h)?;
    Ok((buf.len() as u64, raw_len, codec))
}

/// Every loose blob file, by hash. Files with other names are ignored.
pub(crate) fn list_loose(root: &Path) -> Result<Vec<Hash>> {
    let mut out = Vec::new();
    for dir in fs::read_dir(root.join("blobs"))? {
        let dir = dir?;
        if !dir.file_type()?.is_dir() {
            continue;
        }
        for f in fs::read_dir(dir.path())? {
            let f = f?;
            if let Some(h) = f.file_name().to_str().and_then(|n| n.parse::<Hash>().ok()) {
                out.push(h);
            }
        }
    }
    Ok(out)
}
