// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1b: index rebuild, garbage collection, compaction, and the
//! "freed if deleted" figure.

use std::collections::BTreeSet;
use std::path::Path;

use ferovault_store::{
    Attachment, CaptureId, Error, Exchange, GcOptions, Hash, Manifest, Store, StoreOptions,
};
use proptest::prelude::*;

fn opts() -> StoreOptions {
    StoreOptions {
        pack_threshold: 1024,
        pack_max: 4096,
        ..StoreOptions::default()
    }
}

fn noise(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// Bodies shared between captures: some packed, some loose.
fn pool() -> Vec<Vec<u8>> {
    vec![
        b"tiny".to_vec(),
        noise(1, 200),
        noise(2, 900),
        "compress me ".repeat(300).into_bytes(),
        noise(3, 1500),
        noise(4, 6000),
        noise(5, 50),
        noise(6, 3000),
    ]
}

fn add(store: &Store, tag: u32, picks: &[usize]) -> CaptureId {
    let bodies = pool();
    let mut b = store.batch();
    let mut m = Manifest::new(format!("https://site.example/{tag}"), i64::from(tag));
    for (n, p) in picks.iter().enumerate() {
        let h = b.put(&bodies[*p]).unwrap();
        m.exchanges.push(Exchange {
            started_at: i64::from(tag),
            method: "GET".into(),
            url: format!("https://site.example/{tag}/{n}"),
            request_headers: vec![],
            request_body: None,
            status: 200,
            response_headers: vec![],
            response_body: Some(h),
            body_note: None,
        });
    }
    // A body only this capture has.
    let own = b
        .put(&noise(1000 + tag, 100 + tag as usize % 1500))
        .unwrap();
    m.attachments.push(Attachment {
        kind: "own".into(),
        hash: own,
    });
    b.commit(&m).unwrap()
}

/// Bytes of blob data on disk: loose files plus pack files without their
/// 8-byte headers.
fn disk_bytes(root: &Path) -> u64 {
    fn walk(p: &Path) -> u64 {
        std::fs::read_dir(p)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                if e.file_type().unwrap().is_dir() {
                    walk(&e.path())
                } else {
                    e.metadata().unwrap().len()
                }
            })
            .sum()
    }
    let packs: u64 = std::fs::read_dir(root.join("packs"))
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len() - 8)
        .sum();
    walk(&root.join("blobs")) + packs
}

fn remove_index(root: &Path) {
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(root.join(format!("index.sqlite{ext}")));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Done-when for 1b, part 2: deleting a set of captures and running a
    /// thorough GC frees exactly the "freed if deleted" figure.
    #[test]
    fn freed_bytes_match_the_figure(
        caps in prop::collection::vec(prop::collection::vec(0..8usize, 0..5), 1..10),
        chosen in prop::collection::vec(any::<bool>(), 10),
        churn in 0..4usize,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_with(dir.path(), opts()).unwrap();
        let mut ids = Vec::new();
        for (i, picks) in caps.iter().enumerate() {
            ids.push(add(&store, i as u32, picks));
        }
        // Some earlier deletions, so packs already hold dead space.
        for i in 0..churn {
            let id = add(&store, 100 + i as u32, &[i, 7 - i]);
            store.delete(id).unwrap();
        }
        store.gc(&GcOptions::thorough()).unwrap();
        prop_assert_eq!(store.stats().unwrap().dead_pack_bytes, 0);

        let victims: Vec<CaptureId> = ids
            .iter()
            .zip(&chosen)
            .filter(|(_, c)| **c)
            .map(|(id, _)| *id)
            .collect();
        let before = disk_bytes(dir.path());
        let sizes = store.sizes(&victims).unwrap();
        prop_assert!(sizes.freed_if_deleted <= sizes.total);
        let mut released = 0;
        for id in &victims {
            released += store.delete(*id).unwrap().bytes_released;
        }
        prop_assert_eq!(released, sizes.freed_if_deleted);
        store.gc(&GcOptions::thorough()).unwrap();
        let after = disk_bytes(dir.path());
        prop_assert_eq!(before - after, sizes.freed_if_deleted);
        let r = store.check().unwrap();
        prop_assert!(r.is_ok(), "{:#?}", r.problems);
    }

    /// Done-when for 1b, part 1: a deleted index is rebuilt to the same
    /// state, whatever happened before.
    #[test]
    fn deleted_index_is_rebuilt_to_the_same_state(
        ops in prop::collection::vec((0..3u8, prop::collection::vec(0..8usize, 0..4)), 1..20),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_with(dir.path(), opts()).unwrap();
        let mut live = BTreeSet::new();
        for (i, (op, picks)) in ops.iter().enumerate() {
            match op {
                0 => {
                    live.insert(add(&store, i as u32, picks));
                }
                1 => {
                    if let Some(&id) = live.iter().nth(picks.len() % live.len().max(1)) {
                        store.delete(id).unwrap();
                        live.remove(&id);
                    }
                }
                _ => {
                    let o = if picks.len() % 2 == 0 {
                        GcOptions::thorough()
                    } else {
                        GcOptions::default()
                    };
                    store.gc(&o).unwrap();
                }
            }
        }
        let want = store.logical_dump().unwrap();
        drop(store);
        remove_index(dir.path());
        let store = Store::open_with(dir.path(), opts()).unwrap();
        let report = store.rebuild_report().unwrap().clone();
        prop_assert!(report.problems.is_empty(), "{:#?}", report.problems);
        prop_assert_eq!(report.captures, live.len() as u64);
        prop_assert_eq!(store.logical_dump().unwrap(), want);
        let r = store.check().unwrap();
        prop_assert!(r.is_ok(), "{:#?}", r.problems);
    }
}

#[test]
fn deleted_capture_stays_deleted_and_ids_are_not_reused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let keep = add(&store, 1, &[0, 1]);
    let gone = add(&store, 2, &[2]);
    store.delete(gone).unwrap();
    // No GC: the deleted manifest is still in a pack file.
    drop(store);
    remove_index(dir.path());
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let ids: Vec<_> = store.captures().unwrap().iter().map(|c| c.id).collect();
    assert_eq!(ids, vec![keep]);
    let next = add(&store, 3, &[]);
    assert!(next > gone, "id {next} reused");

    // The same after the log is rewritten without the deleted captures.
    store.delete(next).unwrap();
    assert!(store.gc(&GcOptions::thorough()).unwrap().log_rewritten);
    drop(store);
    remove_index(dir.path());
    let store = Store::open_with(dir.path(), opts()).unwrap();
    assert!(add(&store, 4, &[]) > next);
}

#[test]
fn lost_log_is_written_again() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    add(&store, 1, &[0, 5]);
    let want = store.logical_dump().unwrap();
    drop(store);
    std::fs::remove_file(dir.path().join("captures.log")).unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    assert!(store.check().unwrap().is_ok());
    drop(store);
    remove_index(dir.path());
    let store = Store::open_with(dir.path(), opts()).unwrap();
    assert_eq!(store.logical_dump().unwrap(), want);
}

#[test]
fn index_and_log_both_lost_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    add(&store, 1, &[0]);
    drop(store);
    remove_index(dir.path());
    std::fs::remove_file(dir.path().join("captures.log")).unwrap();
    let err = Store::open_with(dir.path(), opts()).err().unwrap();
    assert!(matches!(err, Error::Corrupt(_)), "{err}");
}

#[test]
fn rebuild_reports_lost_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let id = add(&store, 1, &[5]);
    let big = Hash::of(&pool()[5]);
    drop(store);
    let hex = big.to_hex();
    std::fs::remove_file(dir.path().join("blobs").join(&hex[..2]).join(&hex)).unwrap();
    let store = Store::rebuild_index(dir.path(), opts()).unwrap();
    let rep = store.rebuild_report().unwrap();
    assert_eq!(rep.captures, 1);
    assert_eq!(rep.problems.len(), 1, "{:#?}", rep.problems);
    assert!(rep.problems[0].contains(&hex));
    assert!(!store.check().unwrap().is_ok());
    // The old index was kept.
    assert!(dir.path().join("index.sqlite.old").exists());
    assert_eq!(store.captures().unwrap()[0].id, id);
}

#[test]
fn gc_removes_orphans_but_not_pinned_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    // An orphan loose file, as a crash after the rename leaves it.
    let orphan = noise(77, 5000);
    let mut b = store.batch();
    b.put(&orphan).unwrap();
    std::mem::forget(b); // keeps its pin: an open batch
    let mut open = store.batch();
    let pinned = open.put(&noise(78, 5000)).unwrap();
    let r = store.gc(&GcOptions::thorough()).unwrap();
    assert_eq!(r.loose_removed, 0, "both are pinned");
    drop(open);
    let r = store.gc(&GcOptions::thorough()).unwrap();
    assert_eq!(r.loose_removed, 1);
    assert!(!store.contains(&pinned).unwrap());
    // The forgotten batch's blob is still pinned and still on disk.
    let hex = Hash::of(&orphan).to_hex();
    assert!(dir.path().join("blobs").join(&hex[..2]).join(&hex).exists());
}

#[test]
fn reads_survive_concurrent_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let keep = add(&store, 0, &[0, 1, 2, 3, 6]);
    let m = store.manifest(keep).unwrap();
    let want: Vec<(Hash, Vec<u8>)> = m
        .blobs()
        .into_iter()
        .map(|h| (h, store.get(&h).unwrap()))
        .collect();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 1..60u32 {
                let id = add(&store, i, &[(i % 8) as usize]);
                store.delete(id).unwrap();
                store.gc(&GcOptions::thorough()).unwrap();
            }
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        let mut reads = 0;
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            for (h, data) in &want {
                assert_eq!(&store.get(h).unwrap(), data);
                reads += 1;
            }
        }
        assert!(reads > 0);
    });
    assert!(store.check().unwrap().is_ok());
}

#[test]
fn gc_keeps_rows_pinned_by_an_open_batch() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let id = add(&store, 1, &[1, 5]);
    // A batch reuses the stored bodies, then their only capture goes.
    let mut b = store.batch();
    let small = b.put(&pool()[1]).unwrap();
    let big = b.put(&pool()[5]).unwrap();
    store.delete(id).unwrap();
    store.gc(&GcOptions::thorough()).unwrap();
    let mut m = Manifest::new("https://later.example/", 9);
    for hash in [small, big] {
        m.attachments.push(Attachment {
            kind: "body".into(),
            hash,
        });
    }
    b.commit(&m).unwrap();
    assert_eq!(store.get(&small).unwrap(), pool()[1]);
    assert_eq!(store.get(&big).unwrap(), pool()[5]);
    assert!(store.check().unwrap().is_ok());
}

#[test]
fn rebuild_skips_a_damaged_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let body = noise(9, 200);
    // An abandoned batch leaves a first copy at the start of pack 1.
    let mut b = store.batch();
    b.put(&body).unwrap();
    drop(b);
    let mut b = store.batch();
    let h = b.put(&body).unwrap();
    let mut m = Manifest::new("https://dup.example/", 1);
    m.attachments.push(Attachment {
        kind: "body".into(),
        hash: h,
    });
    b.commit(&m).unwrap();
    let want = store.logical_dump().unwrap();
    drop(store);
    // Damage the first copy's data (8-byte pack header, 53-byte entry header).
    let pack = std::fs::read_dir(dir.path().join("packs"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .min()
        .unwrap();
    let mut bytes = std::fs::read(&pack).unwrap();
    bytes[8 + 53 + 10] ^= 0xff;
    std::fs::write(&pack, bytes).unwrap();
    let store = Store::rebuild_index(dir.path(), opts()).unwrap();
    assert!(store.rebuild_report().unwrap().problems.is_empty());
    assert_eq!(store.logical_dump().unwrap(), want);
    assert_eq!(store.get(&h).unwrap(), body);
    assert!(store.check().unwrap().is_ok());
}
