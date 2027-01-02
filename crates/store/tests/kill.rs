// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Kill a process that is writing to the store, then reopen and check it.
//!
//! The test re-runs its own binary as the writer: `writer_child` loops
//! forever when `FEROVAULT_STORE_CHILD` names a store directory, and
//! returns at once otherwise.

use std::process::{Command, Stdio};
use std::time::Duration;

use ferovault_store::{Exchange, GcOptions, Manifest, Store, StoreOptions};

const CHILD_ENV: &str = "FEROVAULT_STORE_CHILD";

fn opts() -> StoreOptions {
    StoreOptions {
        pack_threshold: 4096,
        pack_max: 64 * 1024,
        ..StoreOptions::default()
    }
}

#[test]
fn writer_child() {
    let Ok(dir) = std::env::var(CHILD_ENV) else {
        return;
    };
    let store = Store::open_with(&dir, opts()).unwrap();
    let mut x = std::process::id();
    // Runs until the parent kills it.
    let mut i = 0u64;
    loop {
        i += 1;
        let mut b = store.batch();
        let mut m = Manifest::new(format!("https://kill.example/{i}"), i as i64);
        for j in 0..(i % 5 + 1) {
            let len = [10usize, 800, 3000, 9000, 40_000][((i + j) % 5) as usize];
            let body: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let h = b.put(&body).unwrap();
            m.exchanges.push(Exchange {
                started_at: i as i64,
                method: "GET".into(),
                url: format!("https://kill.example/{i}/{j}"),
                request_headers: vec![],
                request_body: None,
                status: 200,
                response_headers: vec![],
                response_body: Some(h),
                body_note: None,
            });
        }
        b.commit(&m).unwrap();
        // Delete some older captures, so deletion is killed too.
        if i.is_multiple_of(3) {
            let caps = store.captures().unwrap();
            if caps.len() > 4 {
                store.delete(caps[caps.len() / 2].id).unwrap();
            }
        }
        // And compaction.
        if i.is_multiple_of(7) {
            store.gc(&GcOptions::thorough()).unwrap();
        }
    }
}

#[test]
fn survives_kill() {
    let dir = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let mut seen = 0;
    for round in 0..6u64 {
        let mut child = Command::new(&exe)
            .args(["--exact", "writer_child", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(300 + round * 150));
        child.kill().unwrap();
        child.wait().unwrap();

        let store = Store::open_with(dir.path(), opts()).unwrap();
        let report = store.check().unwrap();
        assert!(report.is_ok(), "round {round}: {:#?}", report.problems);
        seen = seen.max(report.captures);
        // The recovered index can be rebuilt from the files.
        let want = store.logical_dump().unwrap();
        drop(store);
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(dir.path().join(format!("index.sqlite{ext}")));
        }
        let store = Store::open_with(dir.path(), opts()).unwrap();
        assert_eq!(store.logical_dump().unwrap(), want, "round {round}");
        assert!(
            store.check().unwrap().is_ok(),
            "round {round}: after rebuild"
        );
    }
    assert!(seen > 0, "the writer never committed anything");
}
