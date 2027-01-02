// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! HTTP requests through the FeroVault proxy.
//!
//! The crawler has no connection of its own. For https it sends `CONNECT`
//! to the proxy and opens TLS inside the tunnel, trusting only the
//! interception CA: a host the proxy does not intercept fails instead of
//! being fetched around the archive. For http it sends the absolute URL to
//! the proxy. Every request carries the proxy's crawler token.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderMap, HeaderValue};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

/// How to reach the proxy.
#[derive(Clone, Debug)]
pub struct FetchConfig {
    /// The proxy's address.
    pub proxy: SocketAddr,
    /// The proxy's interception CA certificate.
    pub interception_root: CertificateDer<'static>,
    /// The proxy's crawler token ([`ferovault_proxy::RunningProxy::crawler_token`]).
    pub token: String,
    /// The `User-Agent` header. Its first word is the robots.txt product
    /// token.
    pub user_agent: String,
    /// Longest time for one request, body included.
    pub timeout: Duration,
}

impl FetchConfig {
    /// Settings with the default user agent and timeout.
    pub fn new(proxy: SocketAddr, interception_root: CertificateDer<'static>, token: &str) -> Self {
        Self {
            proxy,
            interception_root,
            token: token.to_owned(),
            user_agent: format!("FeroVault/{} (+archive crawler)", env!("CARGO_PKG_VERSION")),
            timeout: Duration::from_secs(60),
        }
    }

    /// The robots.txt product token: the user agent up to `/` or a space.
    pub fn product_token(&self) -> &str {
        self.user_agent
            .split(|c: char| c == '/' || c.is_whitespace())
            .next()
            .unwrap_or("FeroVault")
    }
}

/// What one request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Purpose<'a> {
    /// `Sec-Fetch-Dest`: `document` for pages, `style`, `image`, ... for
    /// requisites. The proxy groups a page's files by it and `Referer`.
    pub dest: &'static str,
    /// The page that needs this file.
    pub referer: Option<&'a str>,
    /// Ask the proxy not to record (robots.txt, dry-run samples).
    pub record: bool,
    /// Keep at most this many body bytes (decoded). The rest is still read,
    /// so that the proxy's copy is complete.
    pub keep: usize,
    /// A `name=value` cookie to send (the rule's consent cookie).
    pub cookie: Option<&'a str>,
    /// More headers (the comparison's conditional request headers).
    pub extra: &'a [(&'static str, String)],
    /// Instead of fetching: hand the proxy a file of this kind for the
    /// open capture of the URL (`PUT`, never sent upstream).
    pub attach: Option<(&'a str, &'a [u8])>,
    /// A page marked through the admin API, or one of its files: the proxy
    /// decrypts the host and records the exchange even when no rule covers
    /// it.
    pub mark: bool,
}

/// A response.
#[derive(Debug)]
pub struct Fetched {
    /// HTTP status.
    pub status: u16,
    /// Response headers.
    pub headers: HeaderMap,
    /// The decoded body, up to [`Purpose::keep`] bytes; None if it could not
    /// be decoded.
    pub body: Option<Vec<u8>>,
    /// Body bytes as sent.
    pub size: u64,
}

impl Fetched {
    /// A header as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

/// Why a request failed.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// Connecting to the proxy, or the connection broke.
    #[error("proxy connection: {0}")]
    Io(#[from] std::io::Error),
    /// The proxy refused the tunnel.
    #[error("proxy refused CONNECT: {0}")]
    Refused(String),
    /// TLS inside the tunnel failed: the proxy does not intercept this host
    /// (or the site's certificate was refused upstream).
    #[error("TLS through the proxy: {0}")]
    Tls(std::io::Error),
    /// HTTP.
    #[error("HTTP: {0}")]
    Http(#[from] hyper::Error),
    /// Not an http or https URL.
    #[error("cannot fetch {0}")]
    Url(String),
    /// Took longer than the timeout.
    #[error("timed out")]
    Timeout,
}

/// Fetches through the proxy.
#[derive(Clone)]
pub struct Fetcher {
    cfg: FetchConfig,
    tls: TlsConnector,
}

impl std::fmt::Debug for Fetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetcher")
            .field("proxy", &self.cfg.proxy)
            .finish()
    }
}

/// The largest decoded page kept for link extraction.
pub const PAGE_KEEP: usize = 8 << 20;

impl Fetcher {
    /// A fetcher for these settings.
    pub fn new(cfg: FetchConfig) -> Result<Self, rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cfg.interception_root.clone())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            cfg,
            tls: TlsConnector::from(Arc::new(tls)),
        })
    }

    /// The settings.
    pub fn config(&self) -> &FetchConfig {
        &self.cfg
    }

    /// Hand the proxy a file (a screenshot) for the capture of `url` that
    /// is still being recorded. Returns the proxy's status: 204 when it was
    /// added, 409 when no capture of the URL is open.
    pub async fn attach(&self, url: &Url, kind: &str, data: &[u8]) -> Result<u16, FetchError> {
        let p = Purpose {
            dest: "empty",
            referer: None,
            record: false,
            keep: 0,
            cookie: None,
            extra: &[],
            attach: Some((kind, data)),
            mark: false,
        };
        Ok(self.get(url, p).await?.status)
    }

    /// GET `url` through the proxy.
    pub async fn get(&self, url: &Url, p: Purpose<'_>) -> Result<Fetched, FetchError> {
        match tokio::time::timeout(self.cfg.timeout, self.get_inner(url, p)).await {
            Ok(r) => r,
            Err(_) => Err(FetchError::Timeout),
        }
    }

    async fn get_inner(&self, url: &Url, p: Purpose<'_>) -> Result<Fetched, FetchError> {
        let host = url
            .host_str()
            .ok_or_else(|| FetchError::Url(url.to_string()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| FetchError::Url(url.to_string()))?;
        let authority = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        };
        let mut tcp = TcpStream::connect(self.cfg.proxy).await?;
        let target = match url.scheme() {
            "https" => {
                // A mark asks for this tunnel to be decrypted; the header
                // goes only to the proxy.
                let mark = if p.mark {
                    format!(
                        "{}: {} mark\r\n",
                        ferovault_proxy::CRAWLER_HEADER,
                        self.cfg.token
                    )
                } else {
                    String::new()
                };
                tcp.write_all(
                    format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{mark}\r\n")
                        .as_bytes(),
                )
                .await?;
                let head = read_head(&mut tcp).await?;
                let first = head.lines().next().unwrap_or("");
                if first.split(' ').nth(1) != Some("200") {
                    return Err(FetchError::Refused(first.to_owned()));
                }
                let name = host.trim_start_matches('[').trim_end_matches(']');
                let name = ServerName::try_from(name.to_owned())
                    .map_err(|_| FetchError::Url(url.to_string()))?;
                let tls = self.tls.connect(name, tcp).await.map_err(FetchError::Tls)?;
                let path = match url.query() {
                    Some(q) => format!("{}?{q}", url.path()),
                    None => url.path().to_owned(),
                };
                return self.send(TokioIo::new(tls), &path, &authority, p).await;
            }
            "http" => url.as_str().to_owned(),
            _ => return Err(FetchError::Url(url.to_string())),
        };
        self.send(TokioIo::new(tcp), &target, &authority, p).await
    }

    async fn send<T>(
        &self,
        io: TokioIo<T>,
        target: &str,
        authority: &str,
        p: Purpose<'_>,
    ) -> Result<Fetched, FetchError>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut send, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let accept = if p.dest == "document" {
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        } else {
            "*/*"
        };
        let mode = if p.dest == "document" {
            "navigate"
        } else {
            "no-cors"
        };
        let token = match (p.attach, p.record) {
            (Some((kind, _)), _) => format!("{} attach={kind}", self.cfg.token),
            (None, true) if p.mark => format!("{} mark", self.cfg.token),
            (None, true) => self.cfg.token.clone(),
            (None, false) => format!("{} no-record", self.cfg.token),
        };
        let method = if p.attach.is_some() {
            hyper::Method::PUT
        } else {
            hyper::Method::GET
        };
        let mut b = hyper::Request::builder()
            .method(method)
            .uri(target)
            .header("host", authority)
            .header("user-agent", &self.cfg.user_agent)
            .header("accept", accept)
            .header("accept-encoding", "gzip, deflate, br")
            .header("sec-fetch-dest", p.dest)
            .header("sec-fetch-mode", mode)
            .header(ferovault_proxy::CRAWLER_HEADER, token);
        if let Some(r) = p.referer
            && let Ok(v) = HeaderValue::from_str(r)
        {
            b = b.header("referer", v);
        }
        for (k, v) in p.extra {
            if let Ok(v) = HeaderValue::from_str(v) {
                b = b.header(*k, v);
            }
        }
        if let Some(c) = p.cookie
            && let Ok(v) = HeaderValue::from_str(c.trim())
        {
            b = b.header("cookie", v);
        }
        let body = p
            .attach
            .map(|(_, d)| Bytes::copy_from_slice(d))
            .unwrap_or_default();
        let req = b
            .body(Full::new(body))
            .map_err(|e| FetchError::Url(e.to_string()))?;
        let res = send.send_request(req).await?;
        let (parts, mut body) = res.into_parts();
        let mut raw = Vec::new();
        let mut size = 0u64;
        // Compressed bodies are kept raw up to a bound, then decoded.
        let raw_cap = if p.keep == 0 {
            0
        } else {
            p.keep.saturating_mul(2).max(1 << 20)
        };
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame?.into_data() {
                size += data.len() as u64;
                if raw.len() < raw_cap {
                    let n = data.len().min(raw_cap - raw.len());
                    raw.extend_from_slice(&data[..n]);
                }
            }
        }
        let body = if p.keep == 0 {
            Some(Vec::new())
        } else {
            let enc = parts
                .headers
                .get("content-encoding")
                .and_then(|v| v.to_str().ok());
            decode(enc, &raw, p.keep)
        };
        Ok(Fetched {
            status: parts.status.as_u16(),
            headers: parts.headers,
            body,
            size,
        })
    }
}

/// Decode up to `keep` bytes; a body cut at the raw cap still gives its start.
fn decode(enc: Option<&str>, raw: &[u8], keep: usize) -> Option<Vec<u8>> {
    ferovault_proxy::decode_prefix(enc, raw, keep)
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> std::io::Result<String> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await? == 0 || head.len() > 16 << 10 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}
