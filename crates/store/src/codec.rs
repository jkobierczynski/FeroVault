// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Blob encoding: stored as is, or zstd-compressed when that saves space.

use std::borrow::Cow;

use crate::{Error, Result};

/// Blobs smaller than this are never compressed.
const MIN_COMPRESS: usize = 64;
/// zstd level: fast, with most of the gain.
const LEVEL: i32 = 3;

/// How a blob's bytes are stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Codec {
    Raw = 0,
    Zstd = 1,
}

impl Codec {
    pub(crate) fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Zstd),
            _ => Err(Error::Corrupt(format!("unknown codec {v}"))),
        }
    }
}

/// A blob ready to be written.
pub(crate) struct Encoded<'a> {
    pub codec: Codec,
    pub data: Cow<'a, [u8]>,
}

/// Compress `raw` if the result is at least 10% smaller.
pub(crate) fn encode(raw: &[u8]) -> Encoded<'_> {
    if raw.len() >= MIN_COMPRESS
        && let Ok(c) = zstd::bulk::compress(raw, LEVEL)
        && c.len() * 10 < raw.len() * 9
    {
        return Encoded {
            codec: Codec::Zstd,
            data: Cow::Owned(c),
        };
    }
    Encoded {
        codec: Codec::Raw,
        data: Cow::Borrowed(raw),
    }
}

/// zstd-compress `src` into `dst` at the same level as [`encode`].
pub(crate) fn encode_stream(src: impl std::io::Read, dst: impl std::io::Write) -> Result<()> {
    zstd::stream::copy_encode(src, dst, LEVEL)?;
    Ok(())
}

/// Undo [`encode`]. `raw_len` is the expected decoded length.
pub(crate) fn decode(codec: Codec, data: Vec<u8>, raw_len: u64) -> Result<Vec<u8>> {
    let out = match codec {
        Codec::Raw => data,
        Codec::Zstd => {
            let cap =
                usize::try_from(raw_len).map_err(|_| Error::Corrupt("blob too large".into()))?;
            zstd::bulk::decompress(&data, cap).map_err(|e| Error::Corrupt(format!("zstd: {e}")))?
        }
    };
    if out.len() as u64 != raw_len {
        return Err(Error::Corrupt(format!(
            "blob length {} instead of {raw_len}",
            out.len()
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_and_random_stay_raw() {
        assert_eq!(encode(b"tiny").codec, Codec::Raw);
        let mut x = 0x9E37_79B9u32;
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        assert_eq!(encode(&noise).codec, Codec::Raw);
    }

    #[test]
    fn text_is_compressed_and_round_trips() {
        let text = "<p>hello world</p>".repeat(200);
        let e = encode(text.as_bytes());
        assert_eq!(e.codec, Codec::Zstd);
        assert!(e.data.len() < text.len() / 4);
        let back = decode(e.codec, e.data.into_owned(), text.len() as u64).unwrap();
        assert_eq!(back, text.as_bytes());
    }

    #[test]
    fn wrong_length_is_corrupt() {
        assert!(decode(Codec::Raw, b"abc".to_vec(), 4).is_err());
    }
}
