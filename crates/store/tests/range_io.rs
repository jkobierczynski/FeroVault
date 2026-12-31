// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! A range from a large raw blob reads about the range, not the blob.
//! Alone in its own test binary, because it counts the whole process's
//! reads (Linux only).

#![cfg(target_os = "linux")]

use std::io::Read;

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

/// Bytes this process has read through read syscalls (Linux).
fn rchar() -> u64 {
    let s = std::fs::read_to_string("/proc/self/io").unwrap();
    s.lines()
        .find_map(|l| l.strip_prefix("rchar: "))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn a_range_reads_no_more_than_it_needs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let data = noise(3, 64 << 20);
    let h = put(&store, &data);
    let before = rchar();
    let mut r = store
        .open_blob(&h)
        .unwrap()
        .read_range(40 << 20, 1 << 20)
        .unwrap();
    let mut got = Vec::new();
    r.read_to_end(&mut got).unwrap();
    let read = rchar() - before;
    assert!(got == data[40 << 20..41 << 20]);
    eprintln!(
        "read {} KiB for a 1024 KiB range of a 64 MiB blob",
        read >> 10
    );
    assert!(read < 2 << 20, "read {} KiB", read >> 10);
    // Control: the counter does see a whole read.
    let before = rchar();
    let mut all = Vec::new();
    store
        .open_blob(&h)
        .unwrap()
        .read_all()
        .read_to_end(&mut all)
        .unwrap();
    assert!(rchar() - before >= 64 << 20);
}
