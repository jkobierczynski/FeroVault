// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Crash at every write step of a workload, reopen, and check the store.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

fn opts() -> StoreOptions {
    // Small enough that the workload uses loose files and several packs.
    StoreOptions {
        pack_threshold: 2048,
        pack_max: 3000,
        ..StoreOptions::default()
    }
}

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

/// Bodies by name. `big` is incompressible and goes to a loose file.
fn bodies() -> HashMap<&'static str, Vec<u8>> {
    HashMap::from([
        ("html", "<p>hello</p>".repeat(100).into_bytes()),
        ("css", b"body { color: red }".to_vec()),
        ("shared", noise(1, 900)),
        ("big", noise(2, 10_000)),
        ("js", noise(3, 1500)),
        ("png", noise(4, 1200)),
        // Streamed through a spool (names starting with `s_`):
        // incompressible, so a raw loose file;
        ("s_noise", noise(5, 9000)),
        // repeats, so a compressed loose file;
        ("s_mixed", noise(6, 3000).repeat(4)),
        // compresses below the pack threshold, so it goes to a pack;
        ("s_text", "<li>item</li>".repeat(2000).into_bytes()),
        // the same content as `big`, so it is not written again.
        ("s_big", noise(2, 10_000)),
    ])
}

fn capture(store: &Store, url: &str, names: &[&str]) -> Result<CaptureId> {
    let b = bodies();
    let mut batch = store.batch();
    let mut m = Manifest::new(url, 1_700_000_000_000);
    for n in names {
        let h = if n.starts_with("s_") {
            let mut s = store.spool();
            for piece in b[n].chunks(700) {
                s.write(piece)?;
            }
            batch.put_spooled(s.finish()?)?
        } else {
            batch.put(&b[n])?
        };
        m.exchanges.push(Exchange {
            started_at: 1_700_000_000_000,
            method: "GET".into(),
            url: format!("{url}{n}"),
            request_headers: vec![Header::new("accept", b"*/*")],
            request_body: None,
            status: 200,
            response_headers: vec![Header::new("content-type", b"text/plain")],
            response_body: Some(h),
            body_note: None,
        });
    }
    batch.commit(&m)
}

/// The workload: the page URL of each capture names its bodies.
const A: (&str, &[&str]) = ("https://a.example/", &["html", "css", "shared", "big"]);
const B: (&str, &[&str]) = (
    "https://b.example/",
    &["shared", "big", "js", "s_noise", "s_big"],
);
const C: (&str, &[&str]) = (
    "https://c.example/",
    &["html", "css", "png", "s_mixed", "s_text"],
);

fn workload(store: &Store) -> Result<()> {
    let a = capture(store, A.0, A.1)?;
    let b = capture(store, B.0, B.1)?;
    // Pins and the trash go into the log too (2h1).
    store.pin(b)?;
    store.trash(a, 5)?;
    store.pin_page(B.0)?;
    store.delete(a)?;
    // Repacks, and rewrites the log (a's records are dead).
    store.gc(&GcOptions::thorough())?;
    let c = capture(store, C.0, C.1)?;
    store.trash(c, 7)?;
    store.restore(c)?;
    store.trash(c, 9)?;
    store.unpin(b)?;
    store.pin_page(C.0)?;
    store.unpin_page(B.0)?;
    store.delete(b)?;
    // An abandoned batch: its blobs must never become visible.
    let mut batch = store.batch();
    batch.put(b"abandoned")?;
    drop(batch);
    let a2 = capture(store, A.0, A.1)?;
    store.pin(a2)?;
    store.gc(&GcOptions::thorough())?;
    Ok(())
}

/// Rebuild the index both ways (forced, and from a deleted index file)
/// and compare with the index as recovery left it.
fn assert_rebuilds_same(root: &Path, ctx: &str) -> Store {
    let store = Store::open_with(root, opts()).unwrap();
    let want = store.logical_dump().unwrap();
    drop(store);

    let store = Store::rebuild_index(root, opts()).unwrap();
    let rep = store.rebuild_report().unwrap();
    assert!(rep.problems.is_empty(), "{ctx}: {:#?}", rep.problems);
    assert_eq!(store.logical_dump().unwrap(), want, "{ctx}: forced rebuild");
    assert_consistent(&store, &format!("{ctx}, forced rebuild"));
    drop(store);

    for ext in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(root.join(format!("index.sqlite{ext}")));
    }
    let store = Store::open_with(root, opts()).unwrap();
    assert!(store.rebuild_report().is_some(), "{ctx}: no rebuild");
    assert_eq!(
        store.logical_dump().unwrap(),
        want,
        "{ctx}: rebuild from nothing"
    );
    assert_consistent(&store, &format!("{ctx}, rebuild from nothing"));
    store
}

/// Every surviving capture still has exactly its own bodies.
fn verify_contents(store: &Store) {
    let b = bodies();
    let known: HashMap<&str, &[&str]> = [A, B, C].into_iter().collect();
    for c in store.captures().unwrap() {
        let names = known[c.page_url.as_str()];
        let m = store.manifest(c.id).unwrap();
        assert_eq!(m.exchanges.len(), names.len());
        for (e, n) in m.exchanges.iter().zip(names) {
            let body = store.get(&e.response_body.unwrap()).unwrap();
            assert_eq!(body, b[n], "{} {n}", c.page_url);
        }
    }
}

fn assert_consistent(store: &Store, ctx: &str) {
    let r = store.check().unwrap();
    assert!(r.is_ok(), "{ctx}: {:#?}", r.problems);
    verify_contents(store);
    assert_eq!(
        temp_files(&store.root().join("blobs")),
        0,
        "{ctx}: temporary files left"
    );
}

/// Loose files the index does not know.
fn orphan_loose(store: &Store) -> usize {
    files::list_loose(store.root())
        .unwrap()
        .into_iter()
        .filter(|h| !store.contains(h).unwrap())
        .count()
}

fn temp_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                temp_files(&e.path())
            } else {
                usize::from(e.file_name().to_string_lossy().contains(".tmp-"))
            }
        })
        .sum()
}

/// The streamed bodies of the workload end up where their comments say.
#[test]
fn streamed_bodies_take_each_path() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    capture(&store, A.0, A.1).unwrap();
    capture(&store, B.0, B.1).unwrap();
    capture(&store, C.0, C.1).unwrap();
    let b = bodies();
    let at = |n: &str| {
        let db = store.inner.db();
        index::blob_location(&db, &Hash::of(&b[n]))
            .unwrap()
            .unwrap()
    };
    let loose_codec = |n: &str| {
        files::inspect_loose(store.root(), &Hash::of(&b[n]))
            .unwrap()
            .2
    };
    assert_eq!(at("s_noise"), Location::Loose);
    assert_eq!(loose_codec("s_noise"), codec::Codec::Raw as u8);
    assert_eq!(at("s_mixed"), Location::Loose);
    assert_eq!(loose_codec("s_mixed"), codec::Codec::Zstd as u8);
    assert!(matches!(at("s_text"), Location::Pack { .. }));
    assert_eq!(Hash::of(&b["s_big"]), Hash::of(&b["big"]));
    for n in ["s_noise", "s_mixed", "s_text", "s_big"] {
        assert_eq!(store.get(&Hash::of(&b[n])).unwrap(), b[n], "{n}");
    }
    assert_eq!(temp_files(&store.root().join("blobs")), 0);
}

#[test]
fn dropped_spools_leave_no_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let mut s = store.spool();
    s.write(&noise(7, 5000)).unwrap();
    assert!(s.on_disk());
    assert_eq!(temp_files(&store.root().join("blobs")), 1);
    drop(s);
    assert_eq!(temp_files(&store.root().join("blobs")), 0);
    let mut s = store.spool();
    s.write(&noise(7, 5000)).unwrap();
    let done = s.finish().unwrap();
    assert_eq!(done.head(10).unwrap(), noise(7, 5000)[..10]);
    drop(done);
    assert_eq!(temp_files(&store.root().join("blobs")), 0);
    // Small spools never touch the disk.
    let mut s = store.spool();
    s.write(b"small").unwrap();
    let done = s.finish().unwrap();
    assert!(!done.on_disk());
    let mut batch = store.batch();
    assert_eq!(batch.put_spooled(done).unwrap(), Hash::of(b"small"));
}

#[test]
fn workload_without_crash() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    workload(&store).unwrap();
    assert_consistent(&store, "clean");
    let s = store.stats().unwrap();
    assert_eq!(s.captures, 2);
    assert_eq!(s.unreferenced, 0);
    assert!(!store.contains(&Hash::of(b"abandoned")).unwrap());
}

#[test]
fn crash_at_every_step() {
    // Count the fail points of a clean run.
    let dir = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let store = Store::open_failing(dir.path(), opts(), move |_| {
        c.fetch_add(1, Ordering::SeqCst);
        false
    })
    .unwrap();
    workload(&store).unwrap();
    drop(store);
    let total = calls.load(Ordering::SeqCst);
    assert!(total > 40, "only {total} fail points");

    for k in 0..total {
        let dir = tempfile::tempdir().unwrap();
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let store = Store::open_failing(dir.path(), opts(), move |p| {
            let hit = n2.fetch_add(1, Ordering::SeqCst) == k;
            if hit {
                eprintln!("crash at {k}: {p:?}");
            }
            hit
        })
        .unwrap();
        let r = workload(&store);
        assert!(matches!(r, Err(Error::Injected)), "step {k}: {r:?}");
        drop(store);

        let store = Store::open_with(dir.path(), opts()).unwrap();
        let ctx = format!("after crash at step {k}");
        assert_consistent(&store, &ctx);
        drop(store);
        let store = assert_rebuilds_same(dir.path(), &ctx);
        // The recovered store keeps working.
        workload(&store).unwrap();
        assert_consistent(&store, &format!("workload after crash at step {k}"));
        // And after a thorough GC nothing dead is left.
        let s = store.stats().unwrap();
        assert_eq!((s.unreferenced, s.dead_pack_bytes), (0, 0), "{ctx}: {s:?}");
        assert_eq!(orphan_loose(&store), 0, "{ctx}");
    }
}

/// A store from 2h: pins and trash in the index, a version-1 log without
/// them. Opening it writes them into a version-2 log, so a rebuild keeps
/// them. Control: rebuilding straight from the old log loses them, which
/// is what 2h did.
#[test]
fn a_log_from_before_marks_is_upgraded_with_the_index_marks() {
    let setup = |dir: &Path| -> (CaptureId, CaptureId) {
        let store = Store::open_with(dir, opts()).unwrap();
        let a = capture(&store, A.0, A.1).unwrap();
        let b = capture(&store, B.0, B.1).unwrap();
        store.pin(a).unwrap();
        store.trash(b, 5).unwrap();
        store.pin_page(A.0).unwrap();
        drop(store);
        let db = index::open(&dir.join("index.sqlite")).unwrap();
        let live = index::live(&db).unwrap();
        let st = index::log_state(&db).unwrap();
        log::write_v1(dir, st.generation, &live);
        index::set_log_state(
            &db,
            index::LogState {
                generation: st.generation,
                seq: live.len() as u64,
                pending: None,
            },
        )
        .unwrap();
        (a, b)
    };
    let remove_index = |dir: &Path| {
        for ext in ["", "-wal", "-shm"] {
            let _ = fs::remove_file(dir.join(format!("index.sqlite{ext}")));
        }
    };
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = setup(dir.path());
    assert_eq!(log::version(dir.path()), 1);
    let store = Store::open_with(dir.path(), opts()).unwrap();
    assert_eq!(log::version(dir.path()), 2, "upgraded on open");
    assert_consistent(&store, "upgraded");
    drop(store);
    remove_index(dir.path());
    let store = Store::open_with(dir.path(), opts()).unwrap();
    assert!(store.rebuild_report().is_some());
    assert!(store.is_pinned(a).unwrap());
    assert_eq!(store.trashed().unwrap()[0].0.id, b);
    assert_eq!(store.pinned_pages().unwrap(), [A.0]);
    assert!(
        store
            .find("GET", &format!("{}css", B.0))
            .unwrap()
            .is_empty()
    );

    // Control: the old log alone.
    let dir = tempfile::tempdir().unwrap();
    let (a, _) = setup(dir.path());
    remove_index(dir.path());
    let store = Store::open_with(dir.path(), opts()).unwrap();
    assert!(!store.is_pinned(a).unwrap());
    assert!(store.trashed().unwrap().is_empty());
    assert!(store.pinned_pages().unwrap().is_empty());
}

#[test]
fn blob_in_use_by_a_batch_survives_delete() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let a = capture(&store, A.0, A.1).unwrap();
    // A second batch reuses A's stored bodies, then A is deleted before
    // the batch commits.
    let b = bodies();
    let mut batch = store.batch();
    let mut m = Manifest::new(C.0, 5);
    for n in ["big", "html"] {
        let h = batch.put(&b[n]).unwrap();
        m.attachments.push(Attachment {
            kind: n.into(),
            hash: h,
        });
    }
    let d = store.delete(a).unwrap();
    // Only the bodies the batch does not use were released.
    assert_eq!(d.blobs_released, 3, "css, shared and the manifest");
    let c = batch.commit(&m).unwrap();
    let r = store.check().unwrap();
    assert!(r.is_ok(), "{:#?}", r.problems);
    let back = store.manifest(c).unwrap();
    assert_eq!(store.get(&back.attachments[0].hash).unwrap(), b["big"]);
    // An abandoned batch leaves its pinned blob unreferenced, not missing.
    let c2 = capture(&store, B.0, B.1).unwrap();
    let mut batch = store.batch();
    batch.put(&b["js"]).unwrap();
    store.delete(c2).unwrap();
    drop(batch);
    assert_eq!(store.stats().unwrap().unreferenced, 1);
    assert!(store.check().unwrap().is_ok());
}

#[test]
fn torn_pack_tail_is_cut_off() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let id = capture(&store, C.0, C.1).unwrap();
    drop(store);
    // Garbage after the committed end, as a crash mid-append leaves it.
    let pack = fs::read_dir(dir.path().join("packs"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .max()
        .unwrap();
    let before = fs::metadata(&pack).unwrap().len();
    fs::OpenOptions::new()
        .append(true)
        .open(&pack)
        .unwrap()
        .write_all(b"FVE1 torn")
        .unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    assert_eq!(fs::metadata(&pack).unwrap().len(), before);
    assert_consistent(&store, "torn tail");
    // Appending continues at the right offset.
    capture(&store, A.0, A.1).unwrap();
    assert_consistent(&store, "after append");
    store.delete(id).unwrap();
    assert_consistent(&store, "after delete");
}

use std::io::Write;
