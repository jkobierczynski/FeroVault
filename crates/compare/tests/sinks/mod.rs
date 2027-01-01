// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Local stand-ins for the places alerts go: an SMTP server (plain or with
//! STARTTLS), an HTTP(S) server and syslog listeners. Each records what it
//! got. Shared with the crawler's alert tests through `#[path]`.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use ferovault_ca::{Authority, LeafCache, LeafOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// A test CA and a TLS server config for `localhost` and 127.0.0.1.
pub struct Tls {
    pub ca: Arc<Authority>,
    pub acceptor: TlsAcceptor,
}

pub fn tls() -> Tls {
    let ca = Arc::new(Authority::generate("alert test", time::OffsetDateTime::now_utc()).unwrap());
    let leaves = LeafCache::new(ca.clone(), LeafOptions::default()).unwrap();
    let leaf = leaves.get("localhost").unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain.clone(), leaf.key())
        .unwrap();
    Tls {
        ca,
        acceptor: TlsAcceptor::from(Arc::new(cfg)),
    }
}

/// Write the CA's certificate to `dir/ca.pem`.
pub fn ca_file(t: &Tls, dir: &std::path::Path) -> std::path::PathBuf {
    let p = dir.join("ca.pem");
    std::fs::write(&p, t.ca.cert().pem()).unwrap();
    p
}

// ------------------------------------------------------------------ SMTP

/// What one SMTP session delivered.
#[derive(Clone, Debug, Default)]
pub struct Mail {
    /// STARTTLS was done before MAIL FROM.
    pub tls: bool,
    /// The decoded AUTH PLAIN: (user, password).
    pub auth: Option<(String, String)>,
    pub from: String,
    pub to: Vec<String>,
    /// The message as sent, without the final dot.
    pub data: String,
}

pub struct Smtp {
    pub addr: SocketAddr,
    pub got: Arc<Mutex<Vec<Mail>>>,
}

/// An SMTP server on 127.0.0.1. With `tls`, it offers STARTTLS and only
/// accepts AUTH after it.
pub async fn smtp(tls: Option<TlsAcceptor>) -> Smtp {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let g = g.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let mut m = Mail::default();
                s.write_all(b"220 test ESMTP\r\n").await.unwrap();
                match session(&mut s, &mut m, tls.is_some()).await {
                    End::Quit => {}
                    End::StartTls => {
                        // A client that does not trust the certificate
                        // stops here.
                        if let Ok(mut t) = tls.unwrap().accept(s).await {
                            m.tls = true;
                            session(&mut t, &mut m, false).await;
                        }
                    }
                }
                g.lock().unwrap().push(m);
            });
        }
    });
    Smtp { addr, got }
}

enum End {
    Quit,
    StartTls,
}

async fn line<S: AsyncRead + Unpin>(s: &mut S) -> Option<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if s.read(&mut b).await.ok()? == 0 {
            return None;
        }
        out.push(b[0]);
        if out.ends_with(b"\r\n") {
            out.truncate(out.len() - 2);
            return String::from_utf8(out).ok();
        }
    }
}

async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    m: &mut Mail,
    offer_tls: bool,
) -> End {
    use base64::Engine as _;
    while let Some(l) = line(s).await {
        let up = l.to_ascii_uppercase();
        let reply: String = if up.starts_with("EHLO") || up.starts_with("HELO") {
            let mut r = String::from("250-test\r\n");
            if offer_tls {
                r.push_str("250-STARTTLS\r\n");
            } else {
                r.push_str("250-AUTH PLAIN\r\n");
            }
            r + "250 8BITMIME\r\n"
        } else if up == "STARTTLS" && offer_tls {
            s.write_all(b"220 go ahead\r\n").await.unwrap();
            return End::StartTls;
        } else if let Some(b) = l.strip_prefix("AUTH PLAIN ") {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .unwrap();
            let parts: Vec<String> = raw
                .split(|c| *c == 0)
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            m.auth = Some((parts[1].clone(), parts[2].clone()));
            "235 ok\r\n".into()
        } else if let Some(f) = up.strip_prefix("MAIL FROM:") {
            let _ = f;
            m.from = l[10..].trim().to_owned();
            "250 ok\r\n".into()
        } else if up.starts_with("RCPT TO:") {
            m.to.push(l[8..].trim().to_owned());
            "250 ok\r\n".into()
        } else if up == "DATA" {
            s.write_all(b"354 go\r\n").await.unwrap();
            let mut data = String::new();
            while let Some(d) = line(s).await {
                if d == "." {
                    break;
                }
                data.push_str(&d);
                data.push_str("\r\n");
            }
            m.data = data;
            "250 queued\r\n".into()
        } else if up == "QUIT" {
            s.write_all(b"221 bye\r\n").await.unwrap();
            return End::Quit;
        } else if up == "RSET" || up == "NOOP" {
            "250 ok\r\n".into()
        } else {
            "502 what\r\n".into()
        };
        s.write_all(reply.as_bytes()).await.unwrap();
    }
    End::Quit
}

/// The body of a message whose body is base64.
pub fn mail_body(data: &str) -> String {
    use base64::Engine as _;
    let (_, body) = data.split_once("\r\n\r\n").unwrap();
    let b: String = body.split_whitespace().collect();
    String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b).unwrap()).unwrap()
}

/// A header's value, unfolded.
pub fn mail_header(data: &str, name: &str) -> Option<String> {
    let (head, _) = data.split_once("\r\n\r\n")?;
    let unfolded = head.replace("\r\n ", " ");
    unfolded.split("\r\n").find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
    })
}

// ------------------------------------------------------------------ HTTP

/// One request the web server got.
#[derive(Clone, Debug, Default)]
pub struct Posted {
    pub head: String,
    pub body: Vec<u8>,
}

impl Posted {
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.split("\r\n").skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }
}

pub struct Web {
    pub addr: SocketAddr,
    pub got: Arc<Mutex<Vec<Posted>>>,
    /// The status it answers with.
    pub status: Arc<Mutex<u16>>,
}

/// An HTTP server on 127.0.0.1 (HTTPS with `tls`), answering `status`.
pub async fn web(tls: Option<TlsAcceptor>, status: u16) -> Web {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let st = Arc::new(Mutex::new(status));
    let (g, st2) = (got.clone(), st.clone());
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (g, st, tls) = (g.clone(), st2.clone(), tls.clone());
            tokio::spawn(async move {
                match tls {
                    Some(a) => {
                        if let Ok(t) = a.accept(s).await {
                            serve(t, g, st).await;
                        }
                    }
                    None => serve(s, g, st).await,
                }
            });
        }
    });
    Web {
        addr,
        got,
        status: st,
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    got: Arc<Mutex<Vec<Posted>>>,
    status: Arc<Mutex<u16>>,
) {
    loop {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match s.read(&mut b).await {
                Ok(1) => head.push(b[0]),
                _ => return,
            }
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let p = Posted {
            head: head.clone(),
            body: Vec::new(),
        };
        let len: usize = p
            .header("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        if s.read_exact(&mut body).await.is_err() {
            return;
        }
        got.lock().unwrap().push(Posted { head, body });
        let code = *status.lock().unwrap();
        let r = format!("HTTP/1.1 {code} X\r\ncontent-length: 2\r\n\r\nok");
        if s.write_all(r.as_bytes()).await.is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------- syslog

/// A UDP syslog listener: each datagram is one message.
pub async fn syslog_udp() -> (SocketAddr, tokio::net::UdpSocket) {
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    (s.local_addr().unwrap(), s)
}

/// A TCP syslog listener: the messages of one connection, split by their
/// octet counts.
pub async fn syslog_tcp() -> (
    SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<Vec<Vec<u8>>>,
) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut all = Vec::new();
            let _ = s.read_to_end(&mut all).await;
            let mut msgs = Vec::new();
            let mut rest = &all[..];
            while let Some(sp) = rest.iter().position(|b| *b == b' ') {
                let n: usize = std::str::from_utf8(&rest[..sp]).unwrap().parse().unwrap();
                msgs.push(rest[sp + 1..sp + 1 + n].to_vec());
                rest = &rest[sp + 1 + n..];
            }
            assert!(rest.is_empty(), "bytes after the last frame");
            let _ = tx.send(msgs);
        }
    });
    (addr, rx)
}
