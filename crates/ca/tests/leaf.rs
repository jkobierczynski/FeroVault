// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Leaf certificates: a TLS client that trusts the CA accepts them.

use std::sync::Arc;

use ferovault_ca::{Authority, Leaf, LeafCache, LeafOptions};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use time::{Duration, OffsetDateTime};

// rustls deprecates ring's provider for lacking post-quantum key exchange;
// that does not matter for checking certificates.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn ca() -> Arc<Authority> {
    Arc::new(Authority::generate("test", OffsetDateTime::now_utc()).unwrap())
}

/// Run a TLS handshake in memory. Ok if the client accepted the server.
fn handshake(root: &Authority, leaf: &Leaf, name: &str) -> Result<(), String> {
    let mut roots = RootCertStore::empty();
    roots.add(root.cert().der().clone()).unwrap();
    let client = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain.clone(), leaf.key())
        .unwrap();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    let mut c = ClientConnection::new(Arc::new(client), name).unwrap();
    let mut s = ServerConnection::new(Arc::new(server)).unwrap();
    for _ in 0..10 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut r = &buf[..];
        while !r.is_empty() {
            s.read_tls(&mut r).unwrap();
        }
        s.process_new_packets()
            .map_err(|e| format!("server: {e}"))?;
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut r = &buf[..];
        while !r.is_empty() {
            c.read_tls(&mut r).unwrap();
        }
        c.process_new_packets()
            .map_err(|e| format!("client: {e}"))?;
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    Err("handshake did not finish".into())
}

#[test]
fn client_trusting_the_ca_accepts_the_leaf() {
    let ca = ca();
    let cache = LeafCache::new(ca.clone(), LeafOptions::default()).unwrap();
    for (host, name) in [
        ("example.com", "example.com"),
        ("WWW.Example.com.", "www.example.com"),
        ("127.0.0.1", "127.0.0.1"),
        ("[::1]", "::1"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        (
            "a-very-long-label-that-goes-on-and-on.and-another-one-of-those.example",
            "a-very-long-label-that-goes-on-and-on.and-another-one-of-those.example",
        ),
    ] {
        let leaf = cache.get(host).unwrap();
        handshake(&ca, &leaf, name).unwrap_or_else(|e| panic!("{host}: {e}"));
    }
}

#[test]
fn leaf_is_refused_for_another_name_or_another_ca() {
    let ca = ca();
    let cache = LeafCache::new(ca.clone(), LeafOptions::default()).unwrap();
    let leaf = cache.get("a.example").unwrap();
    let e = handshake(&ca, &leaf, "b.example").unwrap_err();
    assert!(e.contains("not valid for name"), "{e}");
    let e = handshake(&ca, &leaf, "sub.a.example").unwrap_err();
    assert!(e.contains("not valid for name"), "{e}");
    let other = Authority::generate("other", OffsetDateTime::now_utc()).unwrap();
    let e = handshake(&other, &leaf, "a.example").unwrap_err();
    assert!(e.contains("UnknownIssuer"), "{e}");
}

#[test]
fn cache_reuses_and_renews() {
    let ca = ca();
    let cache = LeafCache::new(ca.clone(), LeafOptions::default()).unwrap();
    let now = OffsetDateTime::now_utc();
    let a = cache.get_at("a.example", now).unwrap();
    let b = cache.get_at("A.EXAMPLE.", now + Duration::days(1)).unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(cache.issued(), 1);
    // Seven days before the end, a new one is issued.
    let c = cache
        .get_at("a.example", now + Duration::days(23) + Duration::minutes(1))
        .unwrap();
    assert!(!Arc::ptr_eq(&a, &c));
    assert_eq!(cache.issued(), 2);
    assert_eq!(cache.len(), 1);
    assert!(a.not_after - now <= Duration::days(30));
}

#[test]
fn least_recently_used_host_is_dropped() {
    let ca = ca();
    let opts = LeafOptions {
        capacity: 3,
        ..Default::default()
    };
    let cache = LeafCache::new(ca, opts).unwrap();
    for h in ["a.example", "b.example", "c.example"] {
        cache.get(h).unwrap();
    }
    cache.get("a.example").unwrap(); // b is now the oldest
    cache.get("d.example").unwrap();
    assert_eq!(cache.len(), 3);
    assert_eq!(cache.issued(), 4);
    cache.get("a.example").unwrap();
    cache.get("c.example").unwrap();
    assert_eq!(cache.issued(), 4);
    cache.get("b.example").unwrap();
    assert_eq!(cache.issued(), 5);
}

#[test]
fn leaf_never_outlives_the_ca() {
    let ca = ca();
    let end = ca.cert().not_after();
    let cache = LeafCache::new(ca, LeafOptions::default()).unwrap();
    let leaf = cache.get_at("a.example", end - Duration::days(2)).unwrap();
    assert_eq!(leaf.not_after, end);
}

#[test]
fn concurrent_requests_share_one_leaf() {
    let cache = Arc::new(LeafCache::new(ca(), LeafOptions::default()).unwrap());
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let c = cache.clone();
            std::thread::spawn(move || c.get("same.example").unwrap())
        })
        .collect();
    let leaves: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(leaves.iter().all(|l| Arc::ptr_eq(l, &leaves[0])));
    assert_eq!(cache.issued(), 1);
}

#[test]
fn bad_hosts_are_refused() {
    let cache = LeafCache::new(ca(), LeafOptions::default()).unwrap();
    for h in ["", "a b", "bücher.example", "a..b", "1.2.3", "*.example"] {
        assert!(cache.get(h).is_err(), "{h:?}");
    }
}
