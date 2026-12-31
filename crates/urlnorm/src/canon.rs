// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Canonical and normalised URLs.

use std::fmt;

use url::Url;

use crate::{Error, ParamLists, Result};

/// A URL in canonical form. See the crate docs.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CanonicalUrl {
    url: Url,
}

/// Parse `input` and bring it to canonical form.
///
/// Accepts absolute `http`, `https`, `ws` and `wss` URLs.
pub fn canonical(input: &str) -> Result<CanonicalUrl> {
    let mut url = Url::parse(input).map_err(|e| Error::InvalidUrl(e.to_string()))?;
    match url.scheme() {
        "http" | "https" | "ws" | "wss" => {}
        s => return Err(Error::UnsupportedScheme(s.to_owned())),
    }
    url.set_fragment(None);
    // Credentials never reach a server in a request line.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    if let Some(h) = url.host_str()
        && h.ends_with('.')
        && !h.trim_end_matches('.').is_empty()
    {
        let trimmed = h.trim_end_matches('.').to_owned();
        url.set_host(Some(&trimmed))
            .map_err(|e| Error::InvalidUrl(e.to_string()))?;
    }
    let path = normalise_escapes(url.path());
    url.set_path(&path);
    if let Some(q) = url.query() {
        let q = normalise_escapes(q);
        url.set_query(Some(&q));
    }
    // Changing the path can, in corner cases, change how it serialises
    // again (for example decoded dots). Parse once more so the result is a
    // fixed point.
    let again = Url::parse(url.as_str()).map_err(|e| Error::InvalidUrl(e.to_string()))?;
    Ok(CanonicalUrl { url: again })
}

/// Decode percent escapes of unreserved characters (RFC 3986 2.3) and
/// write the hex digits of all other escapes in upper case.
pub(crate) fn normalise_escapes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            let v = h * 16 + l;
            if v.is_ascii_alphanumeric() || matches!(v, b'-' | b'.' | b'_' | b'~') {
                out.push(v as char);
            } else {
                out.push('%');
                out.push(char::from(b"0123456789ABCDEF"[usize::from(h)]));
                out.push(char::from(b"0123456789ABCDEF"[usize::from(l)]));
            }
            i += 3;
            continue;
        }
        // A `%` that starts no escape is written as `%25`; otherwise
        // decoding a following escape could make a new one ("%3%30").
        if b[i] == b'%' {
            out.push_str("%25");
            i += 1;
            continue;
        }
        // The URL serialiser only produces ASCII, so bytes are characters;
        // anything else is copied through unchanged.
        let ch = s[i..].chars().next().expect("in bounds");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a query key for comparison with the parameter lists:
/// `+` is a space, invalid UTF-8 is replaced.
pub(crate) fn decode_key(k: &str) -> String {
    let k = k.replace('+', " ");
    percent_encoding::percent_decode_str(&k)
        .decode_utf8_lossy()
        .to_lowercase()
}

impl CanonicalUrl {
    /// The URL as a string.
    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }

    /// The scheme, lower case.
    pub fn scheme(&self) -> &str {
        self.url.scheme()
    }

    /// The host: a lower-case ASCII domain, an IPv4 address, or an IPv6
    /// address in brackets.
    pub fn host(&self) -> &str {
        self.url.host_str().unwrap_or("")
    }

    /// The port, unless it is the scheme's default.
    pub fn port(&self) -> Option<u16> {
        self.url.port()
    }

    /// The host followed by `:port` if the port is not the default.
    pub fn authority(&self) -> String {
        match self.port() {
            Some(p) => format!("{}:{p}", self.host()),
            None => self.host().to_owned(),
        }
    }

    /// The path, starting with `/`.
    pub fn path(&self) -> &str {
        self.url.path()
    }

    /// The query without `?`, if there is one.
    pub fn query(&self) -> Option<&str> {
        self.url.query()
    }

    /// The form used by the normalised replay tier and by rule matching:
    /// parameters that `lists` ignores are removed, empty parameters are
    /// dropped, and the rest are sorted by key. Values of a repeated key
    /// keep their order. An empty query is removed.
    pub fn normalised(&self, lists: &ParamLists) -> CanonicalUrl {
        let mut url = self.url.clone();
        let Some(q) = self.url.query() else {
            return self.clone();
        };
        let mut kept: Vec<(&str, &str)> = q
            .split('&')
            .filter(|seg| !seg.is_empty())
            .map(|seg| (seg.split('=').next().unwrap_or(""), seg))
            .filter(|(k, seg)| {
                let v = seg.get(k.len() + 1..).unwrap_or("");
                lists.classify(&decode_key(k), v).is_none()
            })
            .collect();
        kept.sort_by(|a, b| a.0.cmp(b.0));
        if kept.is_empty() {
            url.set_query(None);
        } else {
            let joined: Vec<&str> = kept.into_iter().map(|(_, seg)| seg).collect();
            url.set_query(Some(&joined.join("&")));
        }
        CanonicalUrl { url }
    }
}

impl fmt::Display for CanonicalUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for CanonicalUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CanonicalUrl({:?})", self.as_str())
    }
}

impl std::str::FromStr for CanonicalUrl {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        canonical(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        assert_eq!(
            normalise_escapes("%7e%41%2f%2F%e2%82%AC"),
            "~A%2F%2F%E2%82%AC"
        );
        assert_eq!(normalise_escapes("100%"), "100%25");
        assert_eq!(normalise_escapes("%4"), "%254");
        assert_eq!(normalise_escapes("%zz%"), "%25zz%25");
        assert_eq!(normalise_escapes("%3%30"), "%2530");
    }
}
