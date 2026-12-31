// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1e0: with the `should_tunnel` hook, a proxy that refuses tunnels
//! never connects upstream, whatever the client sends after `CONNECT`.
//!
//! Each case starts a local "upstream" listener and a hudsucker proxy whose
//! handler answers every request itself (as replay does), then sends a
//! `CONNECT` to the listener followed by some protocol. The listener must
//! see no connection when tunnels are refused, and does see one when they
//! are allowed (the control).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ferovault_ca::{Authority, LeafCache, LeafOptions};
use hudsucker::certificate_authority::CertificateAuthority;
use hudsucker::hyper::{Request, Response, StatusCode};
use hudsucker::hyper_util::client::legacy::connect::HttpConnector;
use hudsucker::rustls::{self, ServerConfig};
use hudsucker::{Body, HttpContext, HttpHandler, Proxy, RequestOrResponse};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// rustls deprecates ring's provider for lacking post-quantum key exchange;
// that does not matter in this test.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Clone)]
struct Ca(Arc<LeafCache>);

impl CertificateAuthority for Ca {
    async fn gen_server_config(
        &self,
        a: &hudsucker::hyper::http::uri::Authority,
    ) -> Arc<ServerConfig> {
        let leaf = self.0.get(a.host()).expect("leaf");
        Arc::new(
            ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(leaf.chain.clone(), leaf.key())
                .unwrap(),
        )
    }
}

/// Answers every request itself, like an offline proxy.
#[derive(Clone)]
struct Offline {
    intercept_connect: bool,
    intercept_tls: bool,
    allow_tunnel: bool,
    asked: Arc<AtomicUsize>,
}

impl HttpHandler for Offline {
    async fn handle_request(&mut self, _: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        if req.method() == hudsucker::hyper::Method::CONNECT {
            return req.into();
        }
        Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::from("offline"))
            .unwrap()
            .into()
    }

    async fn should_intercept_connect(&mut self, _: &HttpContext, _: &Request<Body>) -> bool {
        self.intercept_connect
    }

    async fn should_intercept_tls(
        &mut self,
        _: &HttpContext,
        _: rustls::server::ClientHello<'_>,
    ) -> bool {
        self.intercept_tls
    }

    async fn should_tunnel(&mut self, _: &HttpContext, _: &Request<Body>, _: &[u8]) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.allow_tunnel
    }
}

struct Upstream {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    bytes: Arc<AtomicUsize>,
}

async fn upstream() -> Upstream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let bytes = Arc::new(AtomicUsize::new(0));
    let (c, b) = (connections.clone(), bytes.clone());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            let b = b.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    b.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });
    Upstream {
        addr,
        connections,
        bytes,
    }
}

async fn proxy(h: Offline) -> SocketAddr {
    let ca = Arc::new(Authority::generate("test", time::OffsetDateTime::now_utc()).unwrap());
    let leaves = Arc::new(LeafCache::new(ca, LeafOptions::default()).unwrap());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let p = Proxy::builder()
        .with_listener(l)
        .with_ca(Ca(leaves))
        .with_http_connector(HttpConnector::new())
        .with_http_handler(h)
        .build()
        .unwrap();
    tokio::spawn(p.start());
    addr
}

/// CONNECT to `target` through `proxy`, send `payload`, and read until the
/// proxy closes or a second passes.
async fn connect_and_send(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    s.write_all(payload).await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), s.read_to_end(&mut rest)).await;
    rest
}

fn offline(intercept_connect: bool, intercept_tls: bool, allow_tunnel: bool) -> Offline {
    Offline {
        intercept_connect,
        intercept_tls,
        allow_tunnel,
        asked: Arc::new(AtomicUsize::new(0)),
    }
}

/// The first flight of a real TLS client for `name`.
fn client_hello(name: &str) -> Vec<u8> {
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut c =
        rustls::ClientConnection::new(Arc::new(config), name.to_owned().try_into().unwrap())
            .unwrap();
    let mut out = Vec::new();
    c.write_tls(&mut out).unwrap();
    out
}

async fn case(h: Offline, payload: &[u8]) -> (Upstream, Arc<AtomicUsize>) {
    let up = upstream().await;
    let asked = h.asked.clone();
    let p = proxy(h).await;
    connect_and_send(p, up.addr, payload).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    (up, asked)
}

const SSH: &[u8] = b"SSH-2.0-test\r\n";

#[tokio::test]
async fn unknown_protocol_is_tunnelled_without_the_hook() {
    // Control: the default behaviour reaches the listener.
    let (up, asked) = case(offline(true, true, true), SSH).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(up.connections.load(Ordering::SeqCst), 1);
    assert_eq!(up.bytes.load(Ordering::SeqCst), SSH.len());
}

#[tokio::test]
async fn unknown_protocol_is_refused() {
    let (up, asked) = case(offline(true, true, false), SSH).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(up.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn plain_http_other_than_get_is_refused() {
    // hudsucker only recognises "GET " as HTTP after CONNECT; everything
    // else goes the unknown-protocol way.
    let req = b"POST / HTTP/1.1\r\nHost: x\r\ncontent-length: 0\r\n\r\n";
    let (up, _) = case(offline(true, true, false), req).await;
    assert_eq!(up.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn connect_not_intercepted_is_refused() {
    for payload in [
        SSH,
        &client_hello("example.com")[..],
        b"GET / HTTP/1.1\r\n\r\n",
    ] {
        let (up, asked) = case(offline(false, true, false), payload).await;
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(up.connections.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn tls_not_intercepted_is_refused() {
    let (up, asked) = case(offline(true, false, false), &client_hello("example.com")).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(up.connections.load(Ordering::SeqCst), 0);
    // Control: allowed, the ClientHello reaches the listener.
    let (up, _) = case(offline(true, false, true), &client_hello("example.com")).await;
    assert_eq!(up.connections.load(Ordering::SeqCst), 1);
    assert!(up.bytes.load(Ordering::SeqCst) > 0);
}

#[tokio::test]
async fn intercepted_traffic_is_answered_locally_and_never_asks() {
    // GET after CONNECT is served by the handler; no tunnel, no hook call.
    let up = upstream().await;
    let h = offline(true, true, false);
    let asked = h.asked.clone();
    let p = proxy(h).await;
    let reply = connect_and_send(
        p,
        up.addr,
        b"GET / HTTP/1.1\r\nHost: x\r\nconnection: close\r\n\r\n",
    )
    .await;
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    assert!(reply.ends_with("offline"), "{reply}");
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    assert_eq!(up.connections.load(Ordering::SeqCst), 0);
}
