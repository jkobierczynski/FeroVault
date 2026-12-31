// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Streaming blob reads: whole and ranged, for raw, compressed and packed
//! blobs, and damaged blobs that must never read as complete.

use std::io::Read;
use std::path::PathBuf;

use ferovault_store::{Hash, Store};

fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn text(len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len);
    let mut i = 0u64;
    while v.len() < len {
        v.extend_from_slice(format!("<li id=\"{i}\">item {}</li>\n", i % 97).as_bytes());
        i += 1;
    }
    v.truncate(len);
    v
}

/// Store `data` through a spool, in pieces.
fn put(store: &Store, data: &[u8]) -> Hash {
    let mut s = store.spool();
    for piece in data.chunks(50_000) {
        s.write(piece).unwrap();
    }
    let mut b = store.batch();
    let h = b.put_spooled(s.finish().unwrap()).unwrap();
    let mut m = ferovault_store::Manifest::new("https://t.example/", 1);
    m.exchanges.push(ferovault_store::Exchange {
        started_at: 1,
        method: "GET".into(),
        url: "https://t.example/x".into(),
        request_headers: vec![],
        request_body: None,
        status: 200,
        response_headers: vec![],
        response_body: Some(h),
        body_note: None,
    });
    b.commit(&m).unwrap();
    h
}

fn loose(store: &Store, h: &Hash) -> PathBuf {
    let hex = h.to_hex();
    store.root().join("blobs").join(&hex[..2]).join(hex)
}

/// Read everything; return the bytes read and the error, if any.
fn drain(mut r: impl Read) -> (Vec<u8>, Option<std::io::Error>) {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return (out, None),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => return (out, Some(e)),
        }
    }
}

fn check_reads(store: &Store, data: &[u8], streams: bool) {
    let h = put(store, data);
    let b = store.open_blob(&h).unwrap();
    assert_eq!(b.len(), data.len() as u64);
    assert_eq!(b.streams(), streams);
    let (got, err) = drain(b.read_all());
    assert!(err.is_none(), "{err:?}");
    assert!(got == data, "whole read differs");
    let n = data.len() as u64;
    for (start, len) in [
        (0, 10),
        (n / 2, 1000),
        (n - 7, 7),
        (n, 0),
        (12_345, 200_000),
    ] {
        let r = store.open_blob(&h).unwrap().read_range(start, len).unwrap();
        let (got, err) = drain(r);
        assert!(err.is_none(), "{err:?}");
        assert!(
            got == data[start as usize..(start + len) as usize],
            "range {start}+{len}"
        );
    }
    assert!(store.open_blob(&h).unwrap().read_range(n - 5, 6).is_err());
}

#[test]
fn raw_compressed_and_packed_blobs_read_whole_and_in_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    check_reads(&store, &noise(1, 3 << 20), true);
    check_reads(&store, &text(3 << 20), true);
    // Compresses below the pack threshold: read from memory.
    check_reads(&store, &b"a".repeat(1 << 20), false);
}

#[test]
fn a_damaged_blob_never_reads_as_complete() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let data = noise(2, 1 << 20);
    let h = put(&store, &data);
    let path = loose(&store, &h);
    let good = std::fs::read(&path).unwrap();
    // A flipped byte in the middle, and one in the very last byte.
    for at in [good.len() / 2, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 0x55;
        std::fs::write(&path, &bad).unwrap();
        let (got, err) = drain(store.open_blob(&h).unwrap().read_all());
        let err = err.expect("damage not noticed");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        assert!(
            got.len() < data.len(),
            "the last bytes were handed out ({at})"
        );
    }
    // Cut off.
    std::fs::write(&path, &good[..good.len() - 100]).unwrap();
    let (got, err) = drain(store.open_blob(&h).unwrap().read_all());
    assert_eq!(
        err.expect("short file").kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    assert!(got.len() < data.len());
    // Whole again: reads fine.
    std::fs::write(&path, &good).unwrap();
    let (got, err) = drain(store.open_blob(&h).unwrap().read_all());
    assert!(err.is_none() && got == data);
}
