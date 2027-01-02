// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1g: the free-space reserve. Recording stops before the volume is
//! full, reading and deleting go on, and recording starts again once gc
//! has made room.
//!
//! The volume is a stand-in by default: a fixed size minus the bytes under
//! the store's folder. With `FEROVAULT_RESERVE_DIR` set to a folder on a
//! small real volume (CI mounts a 64 MiB loop file system there), the
//! same scenario runs against the operating system's numbers.

use std::path::Path;
use std::sync::Arc;

use ferovault_store::space::{Probe, Reserve};
use ferovault_store::{Error, Exchange, Manifest, Store, StoreOptions};

const MIB: u64 = 1 << 20;

fn du(p: &Path) -> u64 {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            // Not DirEntry::metadata: on Windows that is the directory
            // listing's copy, which lags for a file still open for writing.
            let Ok(m) = std::fs::metadata(e.path()) else {
                continue;
            };
            n += if m.is_dir() { du(&e.path()) } else { m.len() };
        }
    }
    n
}

/// A volume of `size` bytes that holds only the store.
fn volume(size: u64) -> Probe {
    Arc::new(move |root: &Path| Ok((size.saturating_sub(du(root)), size)))
}

/// Incompressible bytes.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A capture with one 1 MiB body; every third streams 2 MiB through a spool.
fn add(store: &Store, i: u64) -> Result<i64, Error> {
    let mut b = store.batch();
    let body = if i.is_multiple_of(3) {
        let mut s = store.spool();
        for k in 0..32 {
            s.write(&noise(i * 100 + k, 64 << 10))?;
        }
        b.put_spooled(s.finish()?)?
    } else {
        b.put(&noise(i, MIB as usize))?
    };
    let url = format!("https://fill.example/{i}");
    let mut m = Manifest::new(url.clone(), 1_700_000_000_000 + i as i64);
    m.exchanges.push(Exchange {
        started_at: 0,
        method: "GET".into(),
        url,
        request_headers: vec![],
        request_body: None,
        status: 200,
        response_headers: vec![],
        response_body: Some(body),
        body_note: None,
    });
    b.commit(&m)
}

/// Fill until the reserve stops recording; return the ids written.
fn fill(store: &Store, limit: u64) -> (Vec<i64>, Option<Error>) {
    let mut ids = Vec::new();
    for i in 0..limit {
        match add(store, i) {
            Ok(id) => ids.push(id),
            Err(e) => return (ids, Some(e)),
        }
    }
    (ids, None)
}

/// The whole scenario on a store at `root` of a volume with `free` and
/// `reserve`.
fn scenario(
    root: &Path,
    reserve: u64,
    slack: u64,
    probe: Option<Probe>,
    free_now: impl Fn() -> u64,
) {
    let opts = StoreOptions {
        reserve: Reserve::Bytes(reserve),
        probe,
        ..StoreOptions::default()
    };
    let store = Store::open_with(root, opts).unwrap();
    let (ids, err) = fill(&store, 1000);
    let err = err.expect("the reserve stopped recording");
    assert!(matches!(err, Error::Reserve { .. }), "{err}");
    assert!(ids.len() >= 10, "only {} captures fit", ids.len());
    let free = free_now();
    // At most one look's reuse window (8 MiB written, counted) plus the
    // index's growth can pass unseen; the stand-in sees every byte.
    assert!(
        free + slack >= reserve,
        "free {free} went below the reserve {reserve} by more than {slack}"
    );
    let s = store.space().unwrap();
    assert!(!s.recording, "{s:?}");
    assert_eq!(s.stops, 1);
    assert!(!store.recording());
    // Even a small blob is refused; no spool file is left behind.
    assert!(matches!(
        store.batch().put(&noise(999_999, 100)),
        Err(Error::Reserve { .. })
    ));
    let spool_dir = root.join("blobs").join("spool");
    let left = std::fs::read_dir(&spool_dir).map_or(0, |d| d.count());
    assert_eq!(left, 0, "spool files left");
    // Reading goes on.
    let m = store.manifest(ids[0]).unwrap();
    store.get(&m.exchanges[0].response_body.unwrap()).unwrap();
    // Deleting and gc make room; recording starts again.
    for id in &ids[..ids.len() / 2] {
        store.delete(*id).unwrap();
    }
    store.gc(&ferovault_store::GcOptions::thorough()).unwrap();
    let s = store.space().unwrap();
    assert!(s.recording, "{s:?}");
    add(&store, 5000).unwrap();
    assert!(store.check().unwrap().problems.is_empty());
}

#[test]
fn recording_stops_at_the_reserve_and_starts_again_after_gc() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("store");
    let size = 60 * MIB;
    let probe = volume(size);
    let r = root.clone();
    scenario(&root, 20 * MIB, MIB, Some(probe), || size - du(&r));
}

#[test]
fn without_a_reserve_the_same_volume_fills_past_it() {
    // Control: the same writes with the reserve off go past the point where
    // the reserve would have stopped them.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("store");
    let size = 60 * MIB;
    let opts = StoreOptions {
        reserve: Reserve::Off,
        probe: Some(volume(size)),
        ..StoreOptions::default()
    };
    let store = Store::open_with(&root, opts).unwrap();
    let (ids, err) = fill(&store, 50);
    assert!(err.is_none(), "{err:?}");
    assert!(
        size.saturating_sub(du(&root)) < 20 * MIB,
        "{} MiB used",
        du(&root) / MIB
    );
    assert_eq!(ids.len(), 50);
}

#[test]
fn a_spool_that_crosses_the_reserve_stops_mid_stream() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("store");
    let opts = StoreOptions {
        reserve: Reserve::Bytes(20 * MIB),
        probe: Some(volume(30 * MIB)),
        ..StoreOptions::default()
    };
    let store = Store::open_with(&root, opts).unwrap();
    let mut s = store.spool();
    let mut written = 0u64;
    let e = loop {
        match s.write(&noise(written, 256 << 10)) {
            Ok(()) => written += 256 << 10,
            Err(e) => break e,
        }
        assert!(written < 30 * MIB, "never stopped");
    };
    assert!(matches!(e, Error::Reserve { .. }), "{e}");
    assert!(written <= 10 * MIB, "{written}");
    drop(s);
    let left = std::fs::read_dir(root.join("blobs").join("spool")).map_or(0, |d| d.count());
    assert_eq!(left, 0);
}

/// On a real small volume (CI: a 64 MiB loop mount), with the system's
/// numbers.
#[test]
fn on_a_real_small_volume() {
    let Ok(dir) = std::env::var("FEROVAULT_RESERVE_DIR") else {
        eprintln!("FEROVAULT_RESERVE_DIR not set; skipped");
        return;
    };
    let root = Path::new(&dir).join(format!("store-{}", std::process::id()));
    let free = || fs4::available_space(Path::new(&dir)).unwrap();
    let total = fs4::total_space(Path::new(&dir)).unwrap();
    assert!(total < 512 * MIB, "not a small volume: {total}");
    let reserve = free() / 3;
    // Block rounding and the index are not counted byte for byte here.
    scenario(&root, reserve, 2 * MIB, None, free);
    std::fs::remove_dir_all(&root).unwrap();
}
