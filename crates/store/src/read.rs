// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Streaming blob reads, for bodies too large to hold in memory.
//!
//! [`Store::open_blob`](crate::Store::open_blob) gives a [`Blob`] with its
//! length. [`Blob::read_all`] reads it in pieces and checks the hash as it
//! goes. The last bytes are only handed out once the hash matches, so a
//! damaged blob ends in an error, never in a complete read.
//! [`Blob::read_range`] reads part of a blob: by seeking in a raw loose
//! file, or by decoding up to the range in a compressed one. A range is
//! checked for length but not against the hash, which needs every byte;
//! `Store::check` verifies whole blobs.
//!
//! Small blobs live in packs and are read and verified in memory, as with
//! [`Store::get`](crate::Store::get).

use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};

use crate::codec::Codec;
use crate::{Error, Hash, Result, files};

/// An open blob.
pub struct Blob {
    hash: Hash,
    len: u64,
    src: Source,
}

enum Source {
    /// A packed blob, already verified.
    Memory(Vec<u8>),
    /// A loose file, positioned after its header.
    Loose { file: File, codec: Codec },
}

/// Reads a blob or part of one. See the module docs.
pub struct BlobReader {
    r: Box<dyn Read + Send>,
    left: u64,
    verify: Option<(blake3::Hasher, Hash)>,
}

impl std::fmt::Debug for Blob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blob")
            .field("hash", &self.hash)
            .field("len", &self.len)
            .finish()
    }
}

impl Blob {
    pub(crate) fn memory(hash: Hash, data: Vec<u8>) -> Self {
        Self {
            hash,
            len: data.len() as u64,
            src: Source::Memory(data),
        }
    }

    pub(crate) fn loose(hash: Hash, file: File, codec: Codec, len: u64) -> Self {
        Self {
            hash,
            len,
            src: Source::Loose { file, codec },
        }
    }

    /// The blob's hash.
    pub fn hash(&self) -> Hash {
        self.hash
    }

    /// The length of the content in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// True if the blob is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// True if the blob is read from a file, not from memory.
    pub fn streams(&self) -> bool {
        matches!(self.src, Source::Loose { .. })
    }

    /// Read the whole blob, checking it against its hash.
    pub fn read_all(self) -> BlobReader {
        match self.src {
            Source::Memory(v) => BlobReader {
                left: v.len() as u64,
                r: Box::new(Cursor::new(v)),
                verify: None,
            },
            Source::Loose { file, codec } => BlobReader {
                r: decoder(file, codec),
                left: self.len,
                verify: Some((blake3::Hasher::new(), self.hash)),
            },
        }
    }

    /// Read `len` bytes from `start`. The range must lie inside the blob.
    /// Not checked against the hash.
    pub fn read_range(self, start: u64, len: u64) -> Result<BlobReader> {
        let end = start
            .checked_add(len)
            .filter(|e| *e <= self.len)
            .ok_or_else(|| {
                Error::Corrupt(format!(
                    "range {start}+{len} outside a blob of {}",
                    self.len
                ))
            })?;
        let r: Box<dyn Read + Send> = match self.src {
            Source::Memory(v) => Box::new(Cursor::new(v[start as usize..end as usize].to_vec())),
            Source::Loose {
                mut file,
                codec: Codec::Raw,
            } => {
                file.seek(SeekFrom::Current(start as i64))?;
                Box::new(BufReader::with_capacity(64 << 10, file))
            }
            Source::Loose { file, codec } => {
                let mut d = decoder(file, codec);
                let skipped = io::copy(&mut (&mut d).take(start), &mut io::sink())?;
                if skipped != start {
                    return Err(Error::Corrupt(format!("blob {} ends early", self.hash)));
                }
                d
            }
        };
        Ok(BlobReader {
            r,
            left: len,
            verify: None,
        })
    }
}

fn decoder(file: File, codec: Codec) -> Box<dyn Read + Send> {
    match codec {
        Codec::Raw => Box::new(BufReader::with_capacity(64 << 10, file)),
        Codec::Zstd => match zstd::stream::read::Decoder::new(file) {
            Ok(d) => Box::new(d),
            Err(e) => Box::new(Failing(Some(e))),
        },
    }
}

/// A reader that fails on first use.
struct Failing(Option<io::Error>);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self.0.take().unwrap_or_else(|| io::ErrorKind::Other.into()))
    }
}

impl BlobReader {
    /// Bytes still to come.
    pub fn remaining(&self) -> u64 {
        self.left
    }
}

impl Read for BlobReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.r.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "blob ends before its length",
            ));
        }
        self.left -= n as u64;
        if let Some((h, want)) = &mut self.verify {
            h.update(&buf[..n]);
            // Hold back the last bytes until the hash is known to match.
            if self.left == 0 && Hash::from_bytes(*h.finalize().as_bytes()) != *want {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("blob {want}: content does not match its hash"),
                ));
            }
        }
        Ok(n)
    }
}

/// Open the loose blob `h`: the file after its header, the codec and the
/// content length.
pub(crate) fn open_loose(root: &std::path::Path, h: &Hash) -> Result<(File, Codec, u64)> {
    let mut f = match File::open(files::loose_path(root, h)) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Error::Corrupt(format!("loose blob {h} is missing")));
        }
        Err(e) => return Err(e.into()),
    };
    let mut head = [0u8; files::LOOSE_HEADER as usize];
    f.read_exact(&mut head)
        .map_err(|_| Error::Corrupt(format!("loose blob {h}: bad header")))?;
    let (codec, len) = files::parse_loose_header(&head)
        .ok_or_else(|| Error::Corrupt(format!("loose blob {h}: bad header")))?;
    Ok((f, codec, len))
}
