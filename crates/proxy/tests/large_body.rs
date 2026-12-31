// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Steps 2b0 and 2b0b: recording and replaying a body far larger than the
//! memory limits keeps the proxy's memory flat. The body is generated while
//! it is sent and checked byte by byte as it arrives, so the test never
//! holds it either. On Linux the resident set size is sampled during each
//! transfer.

mod common;
use common::*;

use std::sync::atomic::{AtomicBool, AtomicU64};

const LEN: u64 = 256 << 20;
const SEED: u32 = 77;
/// Allowed memory growth during one transfer.
const FLAT: u64 = 64 << 20;

/// Resident set size in bytes (Linux only).
fn rss() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// Samples RSS every 20 ms until stopped.
struct Sampler {
    base: Option<u64>,
    peak: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

impl Sampler {
    fn start() -> Self {
        let base = rss();
        let peak = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (p, s) = (peak.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                if let Some(r) = rss() {
                    p.fetch_max(r, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        Self {
            base,
            peak,
            stop,
            thread,
        }
    }

    /// Stop and check the growth (Linux only).
    fn check(self, what: &str) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.join().unwrap();
        if let Some(base) = self.base {
            let grew = self.peak.load(Ordering::SeqCst).saturating_sub(base);
            eprintln!("RSS grew by {} MiB while {what}", grew >> 20);
            assert!(
                grew < FLAT,
                "memory grew by {} MiB while {what}",
                grew >> 20
            );
        }
    }
}

/// GET `path` through the proxy and check the body is bytes
/// `start..start + len` of the generated stream, reading it in pieces.
async fn fetch(
    s: &Setup,
    port: u16,
    path: &str,
    extra: &str,
    status: u16,
    start: u64,
    len: u64,
) -> HashMap<String, String> {
    let mut tls = tunnel(s.proxy.addr(), "localhost", port, &s.interception)
        .await
        .unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nhost: localhost:{port}\r\nconnection: close\r\n{extra}\r\n"
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let head = read_head(&mut tls).await.unwrap();
    let (first, headers) = parse_headers(&String::from_utf8_lossy(&head));
    assert!(first.contains(&format!(" {status} ")), "{first}");
    assert_eq!(headers["content-length"], len.to_string());
    let mut g = Gen::new(SEED);
    let mut skip = vec![0u8; 1 << 20];
    let mut left = start;
    while left > 0 {
        let n = left.min(skip.len() as u64) as usize;
        g.fill(&mut skip[..n]);
        left -= n as u64;
    }
    let (mut got, mut want) = (vec![0u8; 64 << 10], vec![0u8; 64 << 10]);
    let mut seen = 0u64;
    while seen < len {
        let n = tls.read(&mut got).await.unwrap();
        assert!(n > 0, "body cut off at {seen}");
        g.fill(&mut want[..n]);
        assert_eq!(got[..n], want[..n], "body differs near {}", start + seen);
        seen += n as u64;
    }
    headers
}

#[tokio::test(flavor = "multi_thread")]
async fn a_large_body_is_recorded_and_replayed_with_flat_memory() {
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

    // Record.
    let m = Sampler::start();
    fetch(&s, site.port, "/big.bin", "", 200, 0, LEN).await;
    s.proxy.flush(Duration::from_secs(30)).await;
    m.check(&format!("recording {} MiB", LEN >> 20));
    let caps = s.store.captures().unwrap();
    assert_eq!(caps.len(), 1);
    let man = s.store.manifest(caps[0].id).unwrap();
    assert_eq!(man.exchanges[0].body_note, None);
    let h = man.exchanges[0].response_body.expect("body stored");
    assert_eq!(s.store.open_blob(&h).unwrap().len(), LEN);
    let spool = s.store.root().join("blobs").join("spool");
    assert_eq!(
        std::fs::read_dir(&spool).map(|r| r.count()).unwrap_or(0),
        0,
        "spool files left"
    );

    // Replay offline: the whole body (checked against its hash on the way),
    // then a range from its middle.
    s.proxy.set_mode(Mode::Offline);
    let conns = site.accepted.load(Ordering::SeqCst);
    let m = Sampler::start();
    let h = fetch(&s, site.port, "/big.bin", "", 200, 0, LEN).await;
    m.check(&format!("replaying {} MiB", LEN >> 20));
    assert_eq!(h["x-ferovault-tier"], "exact");
    let start = 100 << 20;
    let last = start + (1 << 20) - 1;
    let range = format!("range: bytes={start}-{last}\r\n");
    let h = fetch(&s, site.port, "/big.bin", &range, 206, start, 1 << 20).await;
    assert_eq!(h["content-range"], format!("bytes {start}-{last}/{LEN}"));
    assert_eq!(
        site.accepted.load(Ordering::SeqCst),
        conns,
        "replay went to the site"
    );
}
