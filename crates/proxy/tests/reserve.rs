// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1g: with the free-space reserve reached, pages still load through
//! the proxy but are not recorded; recording starts again by itself once
//! the volume has room.

mod common;
use common::*;

use std::sync::atomic::AtomicU64;

use ferovault_store::StoreOptions;
use ferovault_store::space::Reserve;

#[tokio::test]
async fn pages_load_but_are_not_recorded_below_the_reserve() {
    let public = ca("public");
    let site = site(public.clone(), Arc::new(|_: &Req| html("<p>the page</p>"))).await;
    let dir = tempfile::tempdir().unwrap();
    let free = Arc::new(AtomicU64::new(10 << 20));
    let f = free.clone();
    let opts = StoreOptions {
        reserve: Reserve::Bytes(100 << 20),
        probe: Some(Arc::new(move |_: &std::path::Path| {
            Ok((f.load(Ordering::SeqCst), 1 << 30))
        })),
        ..StoreOptions::default()
    };
    let store = Store::open_with(dir.path().join("store"), opts).unwrap();
    let interception = ca("interception");
    let leaves = Arc::new(LeafCache::new(interception.clone(), LeafOptions::default()).unwrap());
    let cfg = ProxyConfig {
        rules: archive(&["localhost:*"]),
        upstream: Upstream::Roots(vec![public.cert().der().clone()]),
        trackers: Trackers::none(),
        page_idle: Duration::from_secs(60),
        ..Default::default()
    };
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = RunningProxy::start(cfg, leaves, store.clone(), l)
        .await
        .unwrap();
    let load = |path: &'static str| {
        let (addr, i) = (proxy.addr(), interception.clone());
        let port = site.port;
        async move {
            let h = [("sec-fetch-dest", "document"), ("accept", "text/html")];
            get(addr, "localhost", port, &i, "GET", path, &h, b"")
                .await
                .unwrap()
        }
    };

    // 10 MiB free, a 100 MiB reserve: the page loads, nothing is kept.
    let g = load("/a").await;
    assert_eq!(g.status, 200);
    assert!(String::from_utf8_lossy(&g.body).contains("the page"));
    proxy.flush(Duration::from_secs(5)).await;
    assert!(store.captures().unwrap().is_empty());
    assert_eq!(proxy.not_recorded_reserve(), 1);
    assert!(!store.recording());

    // Control: once the volume has room (a look at most once a second),
    // the next page is recorded again without a restart.
    free.store(500 << 20, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let g = load("/b").await;
    assert_eq!(g.status, 200);
    proxy.flush(Duration::from_secs(5)).await;
    let caps = store.captures().unwrap();
    assert_eq!(caps.len(), 1);
    assert!(caps[0].page_url.ends_with("/b"));
    assert_eq!(proxy.not_recorded_reserve(), 1);
    proxy.shutdown().await;
}
