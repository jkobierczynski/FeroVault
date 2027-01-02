// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! One HTTP/1.1 request per connection, over TCP (the local door) or TLS
//! (the remote door).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;

use crate::{Error, Result, Target};

/// How long a connection may take, and each read.
const TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
}

pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn io(what: impl std::fmt::Display) -> impl Fn(std::io::Error) -> Error {
    move |e| Error::Io(format!("{what}: {e}"))
}

pub(crate) fn connect(addr: &str) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = addr.to_socket_addrs().map_err(io(addr))?.collect();
    let mut last = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(10)) {
            Ok(s) => {
                s.set_read_timeout(Some(TIMEOUT)).map_err(io(addr))?;
                s.set_write_timeout(Some(TIMEOUT)).map_err(io(addr))?;
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(Error::Io(format!(
        "{addr}: {}",
        last.map_or("no address".into(), |e| e.to_string())
    )))
}

/// The host part of `host:port`, as a TLS server name.
pub(crate) fn server_name(addr: &str) -> Result<ServerName<'static>> {
    let host = addr
        .rsplit_once(':')
        .map_or(addr, |(h, _)| h)
        .trim_matches(['[', ']']);
    ServerName::try_from(host.to_string()).map_err(|e| Error::Io(format!("{addr}: {e}")))
}

/// Send one request on `s` and read the answer.
pub(crate) fn exchange<S: Read + Write>(
    s: &mut S,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Answer> {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req += &format!("{k}: {v}\r\n");
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT") {
        req += &format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    req += "\r\n";
    let mut out = req.into_bytes();
    out.extend_from_slice(body);
    s.write_all(&out).map_err(io(host))?;
    s.flush().map_err(io(host))?;
    read_answer(s, host)
}

fn read_answer<S: Read>(s: &mut S, host: &str) -> Result<Answer> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = s.read(&mut chunk).map_err(io(host))?;
        if n == 0 {
            return Err(Error::Io(format!(
                "{host}: the connection closed before an answer"
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let status = head
        .get(9..12)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::Answer(format!("not HTTP: {:?}", head.lines().next())))?;
    let header = |name: &str| {
        head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_string())
        })
    };
    let mut rest = buf[head_end..].to_vec();
    let body = if let Some(len) = header("content-length") {
        let len: usize = len
            .parse()
            .map_err(|_| Error::Answer(format!("Content-Length {len:?}")))?;
        while rest.len() < len {
            let n = s.read(&mut chunk).map_err(io(host))?;
            if n == 0 {
                return Err(Error::Io(format!("{host}: the answer was cut short")));
            }
            rest.extend_from_slice(&chunk[..n]);
        }
        rest.truncate(len);
        rest
    } else {
        // Until the server closes. A TLS peer that closes without
        // close_notify still sent everything.
        loop {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => rest.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(Error::Io(format!("{host}: {e}"))),
            }
        }
        if header("transfer-encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked")) {
            dechunk(&rest)?
        } else {
            rest
        }
    };
    Ok(Answer { status, body })
}

fn dechunk(mut b: &[u8]) -> Result<Vec<u8>> {
    let bad = || Error::Answer("bad chunked body".into());
    let mut out = Vec::new();
    loop {
        let i = b.windows(2).position(|w| w == b"\r\n").ok_or_else(bad)?;
        let size = std::str::from_utf8(&b[..i]).map_err(|_| bad())?;
        let size = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| bad())?;
        b = &b[i + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size + 2 {
            return Err(bad());
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

/// One request to `target`.
pub(crate) fn request(target: &Target, method: &str, path: &str, body: &[u8]) -> Result<Answer> {
    match target {
        Target::Local { addr, token } => {
            let mut s = connect(&addr.to_string())?;
            let auth = format!("Bearer {token}");
            exchange(
                &mut s,
                &addr.to_string(),
                method,
                path,
                &[("Authorization", &auth)],
                body,
            )
        }
        Target::Remote(p) => {
            let cfg = p.tls_config()?;
            let tcp = connect(&p.server)?;
            let conn = rustls::ClientConnection::new(Arc::new(cfg), server_name(&p.server)?)
                .map_err(|e| Error::Io(format!("{}: {e}", p.server)))?;
            let mut s = rustls::StreamOwned::new(conn, tcp);
            exchange(&mut s, &p.server, method, path, &[], body)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_read_by_length_chunks_or_close() {
        let mut a: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}junk";
        let r = read_answer(&mut a, "h").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"{}"[..]));
        let mut a: &[u8] = b"HTTP/1.1 404 No\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let r = read_answer(&mut a, "h").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (404, &b"abcde"[..]));
        let mut a: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert!(read_answer(&mut a, "h").unwrap().body.is_empty());
        let mut a: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort";
        assert!(read_answer(&mut a, "h").is_err());
        assert!(server_name("[::1]:8738").is_ok());
        assert!(server_name("vault.lan:8738").is_ok());
    }
}
