// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Random sequences of writes, deletes and reopens, compared with a model.

use std::collections::BTreeMap;

use ferovault_store::{CaptureId, Exchange, Manifest, Store, StoreOptions};
use proptest::prelude::*;

/// Bodies the operations pick from. Some are compressible, some not, some
/// large enough for a loose file.
fn pool() -> Vec<Vec<u8>> {
    let mut x = 7u32;
    let mut noise = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect()
    };
    vec![
        Vec::new(),
        b"x".to_vec(),
        "abc ".repeat(500).into_bytes(),
        noise(300),
        noise(1500),
        noise(5000),
        "<div>".repeat(4000).into_bytes(),
        noise(20_000),
    ]
}

#[derive(Clone, Debug)]
enum Op {
    Put(Vec<usize>),
    Delete(usize),
    Reopen,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => prop::collection::vec(0..8usize, 0..6).prop_map(Op::Put),
        2 => any::<usize>().prop_map(Op::Delete),
        1 => Just(Op::Reopen),
    ]
}

fn opts() -> StoreOptions {
    StoreOptions {
        pack_threshold: 1024,
        pack_max: 4096,
        ..StoreOptions::default()
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn store_matches_model(ops in prop::collection::vec(op(), 1..25)) {
        let bodies = pool();
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open_with(dir.path(), opts()).unwrap();
        let mut model: BTreeMap<CaptureId, Vec<usize>> = BTreeMap::new();
        for (i, op) in ops.into_iter().enumerate() {
            match op {
                Op::Put(picks) => {
                    let mut b = store.batch();
                    let mut m = Manifest::new(format!("https://site.example/{i}"), i as i64);
                    for p in &picks {
                        let h = b.put(&bodies[*p]).unwrap();
                        m.exchanges.push(Exchange {
                            started_at: i as i64,
                            method: "GET".into(),
                            url: format!("https://site.example/{p}"),
                            request_headers: vec![],
                            request_body: None,
                            status: 200,
                            response_headers: vec![],
                            response_body: Some(h),
                            body_note: None,
                        });
                    }
                    let id = b.commit(&m).unwrap();
                    model.insert(id, picks);
                }
                Op::Delete(n) => {
                    if model.is_empty() {
                        continue;
                    }
                    let id = *model.keys().nth(n % model.len()).unwrap();
                    store.delete(id).unwrap();
                    model.remove(&id);
                }
                Op::Reopen => {
                    drop(store);
                    store = Store::open_with(dir.path(), opts()).unwrap();
                }
            }
            let ids: Vec<CaptureId> = store.captures().unwrap().iter().map(|c| c.id).collect();
            prop_assert_eq!(ids, model.keys().copied().collect::<Vec<_>>());
            for (id, picks) in &model {
                let m = store.manifest(*id).unwrap();
                for (e, p) in m.exchanges.iter().zip(picks) {
                    prop_assert_eq!(&store.get(&e.response_body.unwrap()).unwrap(), &bodies[*p]);
                }
            }
        }
        let report = store.check().unwrap();
        prop_assert!(report.is_ok(), "{:#?}", report.problems);
        prop_assert_eq!(store.stats().unwrap().unreferenced, 0);

        // Deleting everything leaves no loose files behind.
        for id in model.keys() {
            store.delete(*id).unwrap();
        }
        let s = store.stats().unwrap();
        prop_assert_eq!((s.captures, s.blobs, s.stored_bytes), (0, 0, 0));
        let loose = walk(&dir.path().join("blobs"));
        prop_assert_eq!(loose, 0);
    }
}

fn walk(p: &std::path::Path) -> usize {
    std::fs::read_dir(p)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                walk(&e.path())
            } else {
                1
            }
        })
        .sum()
}

#[test]
fn same_content_is_stored_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let body = "same ".repeat(10_000).into_bytes();
    let mut ids = Vec::new();
    for i in 0..3 {
        let mut b = store.batch();
        let h = b.put(&body).unwrap();
        let mut m = Manifest::new("https://dup.example/", i);
        m.exchanges.push(Exchange {
            started_at: i,
            method: "GET".into(),
            url: "https://dup.example/".into(),
            request_headers: vec![],
            request_body: None,
            status: 200,
            response_headers: vec![],
            response_body: Some(h),
            body_note: None,
        });
        ids.push(b.commit(&m).unwrap());
    }
    // One body, three manifests.
    let s = store.stats().unwrap();
    assert_eq!(s.blobs, 4);
    assert!(
        s.stored_bytes < body.len() as u64 / 10,
        "body was compressed"
    );
    assert_eq!(store.find("GET", "https://dup.example/").unwrap().len(), 3);
    // Releasing two copies keeps the body; the last one frees it.
    assert_eq!(store.delete(ids[0]).unwrap().blobs_released, 1);
    assert_eq!(store.delete(ids[1]).unwrap().blobs_released, 1);
    let last = store.delete(ids[2]).unwrap();
    assert_eq!(last.blobs_released, 2);
    assert!(store.check().unwrap().is_ok());
}

#[test]
fn commit_rejects_unknown_blob() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let mut m = Manifest::new("https://x.example/", 0);
    m.attachments.push(ferovault_store::Attachment {
        kind: "snapshot".into(),
        hash: ferovault_store::Hash::of(b"never stored"),
    });
    let err = store.batch().commit(&m).unwrap_err();
    assert!(
        matches!(err, ferovault_store::Error::MissingBlob(_)),
        "{err}"
    );
    assert_eq!(store.stats().unwrap().captures, 0);
}

#[test]
fn second_open_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let _a = Store::open(dir.path()).unwrap();
    let err = Store::open(dir.path()).err().unwrap();
    assert!(matches!(err, ferovault_store::Error::Locked(_)), "{err}");
}

#[test]
fn damaged_blob_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let mut b = store.batch();
    let h = b.put(&[7u8; 1]).unwrap();
    let mut x = 99u32;
    let big: Vec<u8> = (0..50_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    let hb = b.put(&big).unwrap();
    let mut m = Manifest::new("https://d.example/", 0);
    m.attachments.push(ferovault_store::Attachment {
        kind: "a".into(),
        hash: h,
    });
    m.attachments.push(ferovault_store::Attachment {
        kind: "b".into(),
        hash: hb,
    });
    b.commit(&m).unwrap();
    // Flip a byte at the end of the loose file.
    let hex = hb.to_hex();
    let path = dir.path().join("blobs").join(&hex[..2]).join(&hex);
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 0xff;
    std::fs::write(&path, bytes).unwrap();
    assert!(store.get(&hb).is_err());
    assert_eq!(store.get(&h).unwrap(), vec![7u8]);
    let r = store.check().unwrap();
    assert_eq!(r.problems.len(), 1, "{:#?}", r.problems);
}
