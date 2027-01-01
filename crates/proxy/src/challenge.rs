// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Bot challenge and block pages. A capture whose final page is one of
//! these is marked failed (DESIGN.md, capture quality).

use std::io::Read;

/// How much of a decoded page is searched.
const SCAN: usize = 256 << 10;

/// Text found in challenge and block pages of common bot protections.
/// Matched without case.
const MARKERS: &[(&str, &str)] = &[
    ("<title>just a moment...</title>", "Cloudflare challenge"),
    (
        "<title>attention required! | cloudflare</title>",
        "Cloudflare block",
    ),
    ("/cdn-cgi/challenge-platform/", "Cloudflare challenge"),
    ("cf-chl-", "Cloudflare challenge"),
    ("<title>access denied</title>", "access denied page"),
    ("_incapsula_resource", "Imperva challenge"),
    ("captcha-delivery.com", "DataDome challenge"),
    ("px-captcha", "PerimeterX challenge"),
    ("/_sec/cp_challenge/", "Akamai challenge"),
    ("please verify you are a human", "human verification page"),
    (
        "<title>human verification</title>",
        "human verification page",
    ),
];

/// Why a response is a challenge or block page, if it is one.
///
/// `body` is the body as received; it is decoded first according to
/// `content_encoding` (gzip, deflate, br, zstd). Only HTML is checked. The
/// status alone is not enough: some sites answer 403 and let the page
/// solve a challenge, and some 403 pages are real content.
pub fn detect(
    status: u16,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    cf_mitigated: Option<&str>,
    body: &[u8],
) -> Option<&'static str> {
    if cf_mitigated.is_some_and(|v| v.eq_ignore_ascii_case("challenge")) {
        return Some("Cloudflare challenge");
    }
    let html = content_type.is_some_and(|c| c.to_ascii_lowercase().starts_with("text/html"));
    if !html {
        return None;
    }
    let text = decode(content_encoding, body)?;
    let text = String::from_utf8_lossy(&text).to_ascii_lowercase();
    let found = MARKERS
        .iter()
        .find(|(m, _)| text.contains(m))
        .map(|(_, why)| *why);
    // "Access denied" as a title is also used by real pages on 200; only
    // count it with an error status.
    match found {
        Some("access denied page") if status < 400 => None,
        f => f,
    }
}

/// The first [`SCAN`] bytes of the decoded body, or None if it cannot be
/// decoded.
pub fn decode(content_encoding: Option<&str>, body: &[u8]) -> Option<Vec<u8>> {
    decode_up_to(content_encoding, body, SCAN).map(|(d, _)| d)
}

/// The whole decoded body, if it decodes without error and is at most
/// `limit` bytes.
pub fn decode_all(content_encoding: Option<&str>, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    match decode_up_to(content_encoding, body, limit + 1) {
        Some((d, true)) if d.len() <= limit => Some(d),
        _ => None,
    }
}

/// Up to `cap` decoded bytes of a body that may be cut off, or None if it
/// cannot be decoded at all.
pub fn decode_prefix(content_encoding: Option<&str>, body: &[u8], cap: usize) -> Option<Vec<u8>> {
    decode_up_to(content_encoding, body, cap).map(|(d, _)| d)
}

/// Up to `cap` decoded bytes, and whether decoding ended without error.
fn decode_up_to(
    content_encoding: Option<&str>,
    body: &[u8],
    cap: usize,
) -> Option<(Vec<u8>, bool)> {
    let enc = content_encoding
        .unwrap_or("identity")
        .trim()
        .to_ascii_lowercase();
    let mut out = Vec::new();
    let limit = cap as u64;
    let r = match enc.as_str() {
        "" | "identity" => {
            out.extend_from_slice(&body[..body.len().min(cap)]);
            Ok(0)
        }
        "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(body)
            .take(limit)
            .read_to_end(&mut out),
        "deflate" => {
            // Usually zlib, sometimes raw deflate.
            match flate2::read::ZlibDecoder::new(body)
                .take(limit)
                .read_to_end(&mut out)
            {
                Ok(n) => Ok(n),
                Err(_) => {
                    out.clear();
                    flate2::read::DeflateDecoder::new(body)
                        .take(limit)
                        .read_to_end(&mut out)
                }
            }
        }
        "br" => brotli::Decompressor::new(body, 4096)
            .take(limit)
            .read_to_end(&mut out),
        "zstd" => {
            zstd::stream::read::Decoder::new(body).and_then(|d| d.take(limit).read_to_end(&mut out))
        }
        _ => return None,
    };
    // A body cut off by the size limit still decodes its start.
    if r.is_err() && out.is_empty() {
        return None;
    }
    Some((out, r.is_ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const CF: &[u8] = b"<!DOCTYPE html><html><head><title>Just a moment...</title></head>\
        <body><script src=\"/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1\"></script></body></html>";

    #[test]
    fn challenge_pages() {
        let html = Some("text/html; charset=UTF-8");
        assert_eq!(
            detect(403, html, None, None, CF),
            Some("Cloudflare challenge")
        );
        assert_eq!(
            detect(200, html, None, Some("challenge"), b""),
            Some("Cloudflare challenge")
        );
        assert_eq!(detect(200, html, None, None, b"<title>News</title>"), None);
        assert_eq!(detect(200, Some("text/css"), None, None, CF), None);
        let denied = b"<html><title>Access Denied</title></html>";
        assert_eq!(
            detect(403, html, None, None, denied),
            Some("access denied page")
        );
        assert_eq!(detect(200, html, None, None, denied), None);
    }

    #[test]
    fn encoded_bodies() {
        let html = Some("text/html");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(CF).unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(
            detect(503, html, Some("gzip"), None, &gz),
            Some("Cloudflare challenge")
        );
        let mut br = Vec::new();
        brotli::CompressorWriter::new(&mut br, 4096, 5, 22)
            .write_all(CF)
            .unwrap();
        assert_eq!(
            detect(503, html, Some("br"), None, &br),
            Some("Cloudflare challenge")
        );
        let zs = zstd::encode_all(CF, 3).unwrap();
        assert_eq!(
            detect(503, html, Some("zstd"), None, &zs),
            Some("Cloudflare challenge")
        );
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(CF).unwrap();
        assert_eq!(
            detect(503, html, Some("deflate"), None, &z.finish().unwrap()),
            Some("Cloudflare challenge")
        );
        assert_eq!(detect(503, html, Some("x-unknown"), None, CF), None);
        assert_eq!(decode(Some("gzip"), b"not gzip"), None);
    }
}
