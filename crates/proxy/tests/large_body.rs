// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2b0: recording a body far larger than the memory limit keeps the
//! proxy's memory flat. The body is generated while it is sent and checked
//! byte by byte as it arrives, so the test never holds it either. On Linux
//! the resident set size is sampled during the transfer.

mod common;
use common::*;

use std::sync::atomic::{AtomicBool, AtomicU64};

const LEN: u64 = 256 << 20;
const SEED: u32 = 77;

/// Resident set size in bytes (Linux only).
fn rss() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_body_is_recorded_with_flat_memory() {
    let public = ca("public");
    let route: Route = Arc::new(|_r: &Req| Resp::Generated {
        len: LEN,
        seed: SEED,
    });
    let site = site(public.clone(), route).await;
    let s = setup(&public, |c| {
        c.max_body = 1 << 30;
        c.spill_body_at = 1 << 20;
    })
    .await;

    // Sample memory while the body streams.
    let base = rss();
    let peak = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (peak, stop) = (peak.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                if let Some(r) = rss() {
                    peak.fetch_max(r, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };

    let mut tls = tunnel(s.proxy.addr(), "localhost", site.port, &s.interception)
        .await
        .unwrap();
    let req = format!(
        "GET /big.bin HTTP/1.1\r\nhost: localhost:{}\r\nconnection: close\r\n\r\n",
        site.port
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let head = read_head(&mut tls).await.unwrap();
    let (first, headers) = parse_headers(&String::from_utf8_lossy(&head));
    assert!(first.contains(" 200 "), "{first}");
    assert_eq!(headers["content-length"], LEN.to_string());
    let mut g = Gen::new(SEED);
    let (mut got, mut want) = (vec![0u8; 64 << 10], vec![0u8; 64 << 10]);
    let mut seen = 0u64;
    while seen < LEN {
        let n = tls.read(&mut got).await.unwrap();
        assert!(n > 0, "body cut off at {seen}");
        g.fill(&mut want[..n]);
        assert_eq!(got[..n], want[..n], "body differs near {seen}");
        seen += n as u64;
    }
    drop(tls);
    s.proxy.flush(Duration::from_secs(30)).await;
    stop.store(true, Ordering::SeqCst);
    sampler.join().unwrap();

    // The capture holds the whole body.
    let caps = s.store.captures().unwrap();
    assert_eq!(caps.len(), 1);
    let m = s.store.manifest(caps[0].id).unwrap();
    let e = &m.exchanges[0];
    assert_eq!(e.body_note, None);
    let body = s.store.get(&e.response_body.expect("body stored")).unwrap();
    assert_eq!(body.len() as u64, LEN);
    let mut g = Gen::new(SEED);
    let mut want = vec![0u8; body.len()];
    g.fill(&mut want);
    assert!(body == want, "stored body differs");
    let spool = s.store.root().join("blobs").join("spool");
    assert_eq!(
        std::fs::read_dir(&spool).map(|r| r.count()).unwrap_or(0),
        0,
        "spool files left"
    );

    if let Some(base) = base {
        let grew = peak.load(Ordering::SeqCst).saturating_sub(base);
        eprintln!(
            "RSS grew by {} MiB while recording {} MiB",
            grew >> 20,
            LEN >> 20
        );
        assert!(grew < 64 << 20, "memory grew by {} MiB", grew >> 20);
    }
}
