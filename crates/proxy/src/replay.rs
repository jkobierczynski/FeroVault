// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Building replayed responses.

use std::io::Read;

use bytes::Bytes;
use ferovault_store::{BlobReader, Store};
use hudsucker::Body;
use hudsucker::futures;
use hudsucker::hyper::header::{self, HeaderName, HeaderValue};
use hudsucker::hyper::{HeaderMap, Method, Response, StatusCode};
use tokio::sync::mpsc;

use crate::index::{Entry, Tier};
use crate::{challenge, freeze};

/// Largest page the clock script is injected into.
const MAX_INJECT: usize = 32 << 20;

/// Response headers never replayed: connection handling, lengths that are
/// set again, and headers that would make the browser go around the proxy
/// (`alt-svc` offers HTTP/3 over UDP) or report to the network.
const DROP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "content-length",
    "alt-svc",
    "report-to",
    "reporting-endpoints",
    "nel",
    "cache-control",
    "expires",
];

/// What the replay needs to know about the request.
pub struct Asked<'a> {
    /// Method.
    pub method: &'a Method,
    /// Request headers.
    pub headers: &'a HeaderMap,
}

/// Bytes per piece when a body streams from the store.
const PIECE: usize = 64 << 10;
/// Pieces queued between the reader thread and the connection.
const QUEUE: usize = 8;

/// Build the response for a matched entry. Opens the body in the store, so
/// it blocks. A large body is not read here: it streams from the store
/// while the response is sent, checked against its hash on the way, and a
/// damaged one ends the response with an error.
pub fn from_entry(
    store: &Store,
    e: &Entry,
    tier: Tier,
    asked: &Asked<'_>,
    freeze_clock: bool,
) -> Response<Body> {
    let unreadable = |err: &dyn std::fmt::Display| {
        tracing::error!(url = %e.url, error = %err, "archived body unreadable");
        plain(
            StatusCode::INTERNAL_SERVER_ERROR,
            "archived body unreadable",
            "error",
        )
    };
    let mut blob = match e.body {
        Some(h) => match store.open_blob(&h) {
            Ok(b) => Some(b),
            Err(err) => return unreadable(&err),
        },
        None => None,
    };
    let mut status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::OK);
    let mut headers = HeaderMap::new();
    for h in &e.headers {
        let lname = h.name.to_ascii_lowercase();
        if DROP.contains(&lname.as_str()) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::try_from(lname),
            HeaderValue::from_bytes(h.value.as_bytes()),
        ) {
            headers.append(n, v);
        }
    }
    // The body in memory: small blobs, and pages that get the clock script.
    let mut mem: Option<Vec<u8>> = None;
    if blob.as_ref().is_none_or(|b| !b.streams()) {
        let mut v = Vec::new();
        if let Some(b) = blob.take()
            && let Err(err) = b.read_all().read_to_end(&mut v)
        {
            return unreadable(&err);
        }
        mem = Some(v);
    }
    // Clock freezing: decode, inject, serve unencoded, extend the CSP.
    let is_html = e
        .header("content-type")
        .is_some_and(|c| c.to_ascii_lowercase().starts_with("text/html"));
    if freeze_clock
        && is_html
        && e.status == 200
        && *asked.method == Method::GET
        && blob.as_ref().is_none_or(|b| b.len() <= MAX_INJECT as u64)
    {
        if let Some(b) = blob.take() {
            let mut v = Vec::new();
            if let Err(err) = b.read_all().read_to_end(&mut v) {
                return unreadable(&err);
            }
            mem = Some(v);
        }
        let body = mem.as_deref().unwrap_or_default();
        let enc = e.header("content-encoding");
        if let Some(plain_html) = challenge::decode_all(enc, body, MAX_INJECT) {
            // Off on challenge pages: freezing the clock breaks them.
            let challenge =
                challenge::detect(e.status, e.header("content-type"), None, None, &plain_html)
                    .is_some();
            if !challenge {
                let s = freeze::script(e.at);
                let src = freeze::csp_source(&s);
                mem = Some(freeze::inject(&plain_html, &s));
                headers.remove(header::CONTENT_ENCODING);
                let csp: Vec<String> = headers
                    .get_all(header::CONTENT_SECURITY_POLICY)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .map(|v| freeze::patch_csp(v, &src))
                    .collect();
                headers.remove(header::CONTENT_SECURITY_POLICY);
                for v in csp {
                    if let Ok(v) = HeaderValue::from_str(&v) {
                        headers.append(header::CONTENT_SECURITY_POLICY, v);
                    }
                }
                headers.insert("x-ferovault-clock", HeaderValue::from_static("frozen"));
            }
        }
    }
    let total = match (&mem, &blob) {
        (Some(v), _) => v.len() as u64,
        (None, Some(b)) => b.len(),
        (None, None) => 0,
    };
    // What to send: `None` is the whole body.
    let mut range = None;
    if e.status == 200
        && let Some(r) = asked
            .headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
    {
        match parse_range(r, total) {
            Some(Ok((a, b))) => {
                headers.insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes {a}-{b}/{total}")).expect("ascii"),
                );
                range = Some((a, b - a + 1));
                status = StatusCode::PARTIAL_CONTENT;
            }
            Some(Err(())) => {
                let mut res = plain(StatusCode::RANGE_NOT_SATISFIABLE, "", tier.name());
                res.headers_mut().insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{total}")).expect("ascii"),
                );
                mark(res.headers_mut(), e);
                return res;
            }
            None => {}
        }
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    let sent = range.map_or(total, |(_, n)| n);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(sent));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-ferovault-tier", HeaderValue::from_static(tier.name()));
    mark(&mut headers, e);
    let body = if *asked.method == Method::HEAD {
        Body::empty()
    } else {
        match (mem, blob, range) {
            (Some(v), _, None) => Body::from(v),
            (Some(v), _, Some((a, n))) => Body::from(v[a as usize..(a + n) as usize].to_vec()),
            (None, Some(b), None) => stream(b.read_all(), e.url.clone()),
            (None, Some(b), Some((a, n))) => match b.read_range(a, n) {
                Ok(r) => stream(r, e.url.clone()),
                Err(err) => return unreadable(&err),
            },
            (None, None, _) => Body::empty(),
        }
    };
    let mut res = Response::new(body);
    *res.status_mut() = status;
    *res.headers_mut() = headers;
    res
}

/// A body read from the store on a blocking thread, in pieces. A read
/// error (a damaged blob) ends the body with that error, so the response
/// is cut off instead of completing.
fn stream(mut r: BlobReader, url: String) -> Body {
    let (tx, rx) = mpsc::channel::<std::io::Result<Bytes>>(QUEUE);
    tokio::task::spawn_blocking(move || {
        loop {
            let mut buf = vec![0u8; PIECE];
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    buf.truncate(n);
                    if tx.blocking_send(Ok(Bytes::from(buf))).is_err() {
                        // The client went away.
                        break;
                    }
                }
                Err(err) => {
                    tracing::error!(url = %url, error = %err, "archived body damaged; response cut off");
                    let _ = tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    });
    Body::from_stream(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
}

/// The capture headers on a replayed response.
fn mark(h: &mut HeaderMap, e: &Entry) {
    h.insert("x-ferovault-capture", HeaderValue::from(e.capture));
    if let Ok(t) = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(e.at) * 1_000_000)
        && let Ok(s) = t.format(&time::format_description::well_known::Rfc3339)
        && let Ok(v) = HeaderValue::from_str(&s)
    {
        h.insert("x-ferovault-captured-at", v);
    }
}

/// A single byte range: Some(Ok((first, last))), Some(Err) when it cannot
/// be satisfied, None when the header is not a single byte range (then the
/// whole body is sent, which HTTP allows).
fn parse_range(v: &str, len: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = v.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let (a, b) = (a.trim(), b.trim());
    if len == 0 {
        return Some(Err(()));
    }
    let r = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        if n == 0 {
            return Some(Err(()));
        }
        (len.saturating_sub(n), len - 1)
    } else {
        let first: u64 = a.parse().ok()?;
        let last = if b.is_empty() {
            len - 1
        } else {
            b.parse::<u64>().ok()?.min(len - 1)
        };
        if first >= len || first > last {
            return Some(Err(()));
        }
        (first, last)
    };
    Some(Ok(r))
}

/// The empty answers for unmatched requests in Offline and Time travel
/// mode: a permissive answer to a CORS preflight, and `204 No Content` for
/// POST, `sendBeacon` and other non-GET calls, and for tracker hosts.
pub fn empty(asked: &Asked<'_>, tracker: bool) -> Option<Response<Body>> {
    let h = asked.headers;
    if *asked.method == Method::OPTIONS && h.contains_key("access-control-request-method") {
        let mut res = plain(StatusCode::NO_CONTENT, "", "empty");
        let r = res.headers_mut();
        let origin = h
            .get(header::ORIGIN)
            .cloned()
            .unwrap_or(HeaderValue::from_static("*"));
        r.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        r.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        if let Some(m) = h.get("access-control-request-method") {
            r.insert(header::ACCESS_CONTROL_ALLOW_METHODS, m.clone());
        }
        if let Some(x) = h.get("access-control-request-headers") {
            r.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, x.clone());
        }
        r.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        r.insert(header::VARY, HeaderValue::from_static("origin"));
        return Some(res);
    }
    if tracker || !matches!(*asked.method, Method::GET | Method::HEAD) {
        return Some(plain(StatusCode::NO_CONTENT, "", "empty"));
    }
    None
}

/// "Not archived": a page for documents, a plain 404 otherwise.
pub fn not_archived(url: &str, document: bool) -> Response<Body> {
    if !document {
        return plain(StatusCode::NOT_FOUND, "", "miss");
    }
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>Not archived</title>\
         <h1>Not archived</h1><p><code>{}</code> is not in the archive.</p>\
         <p>FeroVault is offline, so it was not fetched.</p>\
         <p><button disabled title=\"Queueing comes with the admin API\">Queue it</button></p>",
        escape(url)
    );
    let mut res = Response::new(Body::from(html));
    *res.status_mut() = StatusCode::NOT_FOUND;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-ferovault-tier", HeaderValue::from_static("miss"));
    res
}

/// A small plain response with the tier header.
pub fn plain(status: StatusCode, text: &'static str, tier: &'static str) -> Response<Body> {
    let mut res = Response::new(Body::from(text));
    *res.status_mut() = status;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-ferovault-tier", HeaderValue::from_static(tier));
    if !text.is_empty() {
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }
    res
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Some(Ok((0, 9))));
        assert_eq!(parse_range("bytes=90-", 100), Some(Ok((90, 99))));
        assert_eq!(parse_range("bytes=-10", 100), Some(Ok((90, 99))));
        assert_eq!(parse_range("bytes=50-500", 100), Some(Ok((50, 99))));
        assert_eq!(parse_range("bytes=100-", 100), Some(Err(())));
        assert_eq!(parse_range("bytes=9-3", 100), Some(Err(())));
        assert_eq!(parse_range("bytes=0-1,5-6", 100), None);
        assert_eq!(parse_range("items=0-1", 100), None);
    }
}
