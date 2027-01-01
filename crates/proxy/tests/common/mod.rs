// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Test sites, a client that goes through the proxy, and proxy setup,
//! shared by the proxy test files.

#![allow(dead_code, unused_imports)]

pub use std::collections::HashMap;
pub use std::net::SocketAddr;
pub use std::sync::atomic::{AtomicUsize, Ordering};
pub use std::sync::{Arc, Mutex};
pub use std::time::{Duration, Instant};

pub use ferovault_ca::{Authority, LeafCache, LeafOptions};
pub use ferovault_proxy::rules::RuleSet;
pub use ferovault_proxy::{Mode, ProxyConfig, RunningProxy, Trackers, Upstream};
pub use ferovault_store::Store;
pub use ferovault_urlnorm::Pattern;
pub use rustls::pki_types::ServerName;
pub use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
pub use tokio::net::{TcpListener, TcpStream};
pub use tokio_rustls::{TlsAcceptor, TlsConnector};

pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Rules from TOML text.
pub fn rule_set(toml: &str) -> Arc<RuleSet> {
    Arc::new(RuleSet::parse(toml).unwrap_or_else(|e| panic!("{e}")))
}

/// One rule that archives these patterns.
pub fn archive(include: &[&str]) -> Arc<RuleSet> {
    let list: Vec<String> = include.iter().map(|p| format!("{p:?}")).collect();
    rule_set(&format!(
        "[[rule]]\nname = \"test\"\ninclude = [{}]\n",
        list.join(", ")
    ))
}

pub fn ca(label: &str) -> Arc<Authority> {
    Arc::new(Authority::generate(label, time::OffsetDateTime::now_utc()).unwrap())
}

// ---------------------------------------------------------------- sites

#[derive(Clone, Debug)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub enum Resp {
    Full {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    },
    /// Close the connection without an answer.
    Hangup,
    /// `len` bytes from [`Gen`] with this seed, made while writing, so
    /// the test itself never holds the body.
    Generated { len: u64, seed: u32 },
    /// Chunked, each chunk after its delay.
    Stream {
        content_type: &'static str,
        chunks: Vec<(Duration, Vec<u8>)>,
    },
}

pub fn html(body: &str) -> Resp {
    Resp::Full {
        status: 200,
        headers: vec![("content-type", "text/html; charset=utf-8".into())],
        body: body.as_bytes().to_vec(),
    }
}

pub type Route = Arc<dyn Fn(&Req) -> Resp + Send + Sync>;

pub struct Site {
    pub port: u16,
    pub seen: Arc<Mutex<Vec<Req>>>,
    /// TCP connections accepted.
    pub accepted: Arc<AtomicUsize>,
}

/// A TLS test site on 127.0.0.1 with a certificate for `localhost` and
/// `127.0.0.1` from `issuer`.
pub async fn site(issuer: Arc<Authority>, route: Route) -> Site {
    let leaves = LeafCache::new(issuer, LeafOptions::default()).unwrap();
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(Arc::new(leaves))));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    let s = seen.clone();
    let n = accepted.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            n.fetch_add(1, Ordering::SeqCst);
            let (acceptor, route, s) = (acceptor.clone(), route.clone(), s.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                while let Some(req) = read_request(&mut tls).await {
                    s.lock().unwrap().push(req.clone());
                    if write_response(&mut tls, route(&req)).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Site {
        port,
        seen,
        accepted,
    }
}

pub struct Resolver(Arc<LeafCache>);

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Resolver")
    }
}

impl rustls::server::ResolvesServerCert for Resolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let name = hello.server_name().unwrap_or("127.0.0.1");
        let leaf = self.0.get(name).ok()?;
        let key = provider().key_provider.load_private_key(leaf.key()).ok()?;
        Some(Arc::new(rustls::sign::CertifiedKey::new(
            leaf.chain.clone(),
            key,
        )))
    }
}

pub async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.ok()? == 0 {
            return None;
        }
        head.push(b[0]);
    }
    Some(head)
}

pub fn parse_headers(head: &str) -> (String, HashMap<String, String>) {
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("").to_owned();
    let mut h = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            h.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    (first, h)
}

pub async fn read_request<S: AsyncRead + Unpin>(s: &mut S) -> Option<Req> {
    let head = String::from_utf8(read_head(s).await?).ok()?;
    let (first, headers) = parse_headers(&head);
    let mut parts = first.split(' ');
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let body = read_body(s, &headers).await?;
    Some(Req {
        method,
        path,
        headers,
        body,
    })
}

pub async fn read_body<S: AsyncRead + Unpin>(
    s: &mut S,
    h: &HashMap<String, String>,
) -> Option<Vec<u8>> {
    if h.get("transfer-encoding")
        .is_some_and(|t| t.contains("chunked"))
    {
        let mut out = Vec::new();
        loop {
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while !line.ends_with(b"\r\n") {
                if s.read(&mut b).await.ok()? == 0 {
                    return None;
                }
                line.push(b[0]);
            }
            let n = usize::from_str_radix(
                std::str::from_utf8(&line).ok()?.trim().split(';').next()?,
                16,
            )
            .ok()?;
            let mut chunk = vec![0u8; n + 2];
            s.read_exact(&mut chunk).await.ok()?;
            if n == 0 {
                return Some(out);
            }
            out.extend_from_slice(&chunk[..n]);
        }
    }
    let n: usize = h
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; n];
    s.read_exact(&mut body).await.ok()?;
    Some(body)
}

pub async fn write_response<S: AsyncWrite + Unpin>(s: &mut S, r: Resp) -> std::io::Result<()> {
    match r {
        Resp::Hangup => return Err(std::io::ErrorKind::ConnectionAborted.into()),
        Resp::Full {
            status,
            headers,
            body,
        } => {
            let mut head = format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\n", body.len());
            for (k, v) in headers {
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            head.push_str("\r\n");
            s.write_all(head.as_bytes()).await?;
            s.write_all(&body).await?;
        }
        Resp::Generated { len, seed } => {
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {len}\r\n\r\n"
            );
            s.write_all(head.as_bytes()).await?;
            let mut g = Gen::new(seed);
            let mut buf = vec![0u8; 64 << 10];
            let mut left = len;
            while left > 0 {
                let n = left.min(buf.len() as u64) as usize;
                g.fill(&mut buf[..n]);
                s.write_all(&buf[..n]).await?;
                left -= n as u64;
            }
        }
        Resp::Stream {
            content_type,
            chunks,
        } => {
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncache-control: no-cache\r\n\
                 transfer-encoding: chunked\r\n\r\n"
            );
            s.write_all(head.as_bytes()).await?;
            s.flush().await?;
            for (delay, c) in chunks {
                tokio::time::sleep(delay).await;
                s.write_all(format!("{:x}\r\n", c.len()).as_bytes()).await?;
                s.write_all(&c).await?;
                s.write_all(b"\r\n").await?;
                s.flush().await?;
            }
            s.write_all(b"0\r\n\r\n").await?;
        }
    }
    s.flush().await
}

/// A deterministic byte stream (xorshift), incompressible.
pub struct Gen(u32);

impl Gen {
    pub fn new(seed: u32) -> Self {
        Self(seed.wrapping_mul(2_654_435_761) | 1)
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 17;
            self.0 ^= self.0 << 5;
            *b = self.0 as u8;
        }
    }
}

// --------------------------------------------------------------- client

pub struct Got {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub fn client(root: &Authority) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.cert().der().clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

/// CONNECT through the proxy and open TLS to `host:port`, trusting only
/// `root`. Fails if the certificate the client sees is not from `root`.
pub async fn tunnel(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    root: &Authority,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(
        format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n").as_bytes(),
    )
    .await?;
    let head = read_head(&mut s)
        .await
        .ok_or(std::io::ErrorKind::UnexpectedEof)?;
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    client(root)
        .connect(ServerName::try_from(host.to_owned()).unwrap(), s)
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn get(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    root: &Authority,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<Got> {
    let mut tls = tunnel(proxy, host, port, root).await?;
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nhost: {host}:{port}\r\nconnection: close\r\n");
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("content-length: {}\r\n\r\n", body.len()));
    tls.write_all(req.as_bytes()).await?;
    tls.write_all(body).await?;
    let head = read_head(&mut tls)
        .await
        .ok_or(std::io::ErrorKind::UnexpectedEof)?;
    let (first, headers) = parse_headers(&String::from_utf8_lossy(&head));
    let status = first.split(' ').nth(1).unwrap().parse().unwrap();
    let body = read_body(&mut tls, &headers)
        .await
        .ok_or(std::io::ErrorKind::UnexpectedEof)?;
    Ok(Got {
        status,
        headers,
        body,
    })
}

// ---------------------------------------------------------------- setup

pub struct Setup {
    pub proxy: RunningProxy,
    pub store: Store,
    pub interception: Arc<Authority>,
    pub leaves: Arc<LeafCache>,
    pub _dir: tempfile::TempDir,
}

pub async fn setup(public: &Authority, edit: impl FnOnce(&mut ProxyConfig)) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("store")).unwrap();
    let interception = ca("interception");
    let leaves = Arc::new(LeafCache::new(interception.clone(), LeafOptions::default()).unwrap());
    let mut cfg = ProxyConfig {
        rules: archive(&["localhost:*"]),
        upstream: Upstream::Roots(vec![public.cert().der().clone()]),
        trackers: Trackers::none(),
        page_idle: Duration::from_secs(60),
        ..Default::default()
    };
    edit(&mut cfg);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = RunningProxy::start(cfg, leaves.clone(), store.clone(), l)
        .await
        .unwrap();
    Setup {
        proxy,
        store,
        interception,
        leaves,
        _dir: dir,
    }
}

pub fn header<'a>(e: &'a ferovault_store::Exchange, name: &str) -> Option<&'a [u8]> {
    e.request_headers
        .iter()
        .chain(&e.response_headers)
        .find(|h| h.name == name)
        .map(|h| h.value.as_bytes())
}
