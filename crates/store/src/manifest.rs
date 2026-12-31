// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Capture manifests: one record per capture, stored as a blob.
//!
//! A manifest lists every exchange of a capture with the hashes of the
//! bodies it needs. Because manifests are blobs too, the SQLite index can
//! be rebuilt from them (step 1b).

use serde::{Deserialize, Serialize};

use crate::{Error, Hash, Result};

/// Current manifest format.
pub const MANIFEST_VERSION: u32 = 1;

/// Everything recorded for one capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Format version, [`MANIFEST_VERSION`].
    pub version: u32,
    /// When the capture started, in milliseconds since the Unix epoch.
    pub captured_at: i64,
    /// The page the capture is about.
    pub page_url: String,
    /// The rule that caused the capture, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The collection the capture belongs to, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    /// HTTP exchanges, in the order they started.
    pub exchanges: Vec<Exchange>,
    /// Other blobs that belong to the capture, such as a page snapshot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    /// Captured while logged in: left out of exports and sharing unless
    /// included on purpose.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// Why the capture failed, for example a bot challenge page. Cleanup
    /// removes failed captures first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
}

/// One request and its response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    /// When the request started, in milliseconds since the Unix epoch.
    pub started_at: i64,
    /// Request method.
    pub method: String,
    /// Absolute request URL.
    pub url: String,
    /// Request headers, in order.
    pub request_headers: Vec<Header>,
    /// Request body, if it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<Hash>,
    /// Response status code.
    pub status: u16,
    /// Response headers, in order.
    pub response_headers: Vec<Header>,
    /// Response body as received (still content-encoded), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body: Option<Hash>,
    /// Why a body is missing although there was one, for example
    /// `too large` or `incomplete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_note: Option<String>,
}

/// A header. Values that are not UTF-8 are kept byte for byte.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// Header name.
    pub name: String,
    /// Header value.
    pub value: HeaderValue,
}

impl Header {
    /// A header from a name and raw value bytes.
    pub fn new(name: impl Into<String>, value: &[u8]) -> Self {
        let value = match std::str::from_utf8(value) {
            Ok(s) => HeaderValue::Text(s.to_owned()),
            Err(_) => HeaderValue::Bytes(value.to_vec()),
        };
        Self {
            name: name.into(),
            value,
        }
    }
}

/// A header value: text when it is UTF-8, raw bytes otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HeaderValue {
    /// UTF-8 value.
    Text(String),
    /// Value that is not UTF-8.
    Bytes(Vec<u8>),
}

impl HeaderValue {
    /// The value's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(s) => s.as_bytes(),
            Self::Bytes(b) => b,
        }
    }
}

/// A blob attached to a capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// What it is, for example `snapshot` or `screenshot`.
    pub kind: String,
    /// The blob.
    pub hash: Hash,
}

impl Manifest {
    /// A new manifest with no exchanges.
    pub fn new(page_url: impl Into<String>, captured_at: i64) -> Self {
        Self {
            version: MANIFEST_VERSION,
            captured_at,
            page_url: page_url.into(),
            rule: None,
            collection: None,
            exchanges: Vec::new(),
            attachments: Vec::new(),
            private: false,
            failed: None,
        }
    }

    /// Every blob the manifest refers to, each once, in a stable order.
    pub fn blobs(&self) -> Vec<Hash> {
        let mut v: Vec<Hash> = self
            .exchanges
            .iter()
            .flat_map(|e| [e.request_body, e.response_body])
            .flatten()
            .chain(self.attachments.iter().map(|a| a.hash))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.version != MANIFEST_VERSION {
            return Err(Error::Invalid(format!(
                "manifest version {} is not {MANIFEST_VERSION}",
                self.version
            )));
        }
        Ok(serde_json::to_vec(self)?)
    }

    pub(crate) fn from_bytes(b: &[u8]) -> Result<Self> {
        let m: Self = serde_json::from_slice(b)?;
        if m.version != MANIFEST_VERSION {
            return Err(Error::Corrupt(format!("manifest version {}", m.version)));
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_without_the_1e_fields_still_read() {
        let old = br#"{"version":1,"captured_at":5,"page_url":"https://a.example/","exchanges":[{"started_at":5,"method":"GET","url":"https://a.example/","request_headers":[],"status":200,"response_headers":[]}]}"#;
        let m = Manifest::from_bytes(old).unwrap();
        assert!(!m.private);
        assert_eq!(m.failed, None);
        assert_eq!(m.exchanges[0].body_note, None);
        // And the new fields are left out when unset, so old readers are
        // not surprised by them.
        let s = String::from_utf8(m.to_bytes().unwrap()).unwrap();
        assert!(
            !s.contains("private") && !s.contains("failed") && !s.contains("body_note"),
            "{s}"
        );
    }

    #[test]
    fn header_bytes_survive() {
        let h = Header::new("x-odd", &[0xff, b'a']);
        let json = serde_json::to_string(&h).unwrap();
        let back: Header = serde_json::from_str(&json).unwrap();
        assert_eq!(back.value.as_bytes(), &[0xff, b'a']);
        assert_eq!(Header::new("a", b"b").value, HeaderValue::Text("b".into()));
    }

    #[test]
    fn blobs_are_unique_and_sorted() {
        let (a, b) = (Hash::of(b"a"), Hash::of(b"b"));
        let mut m = Manifest::new("https://example.com/", 1);
        for body in [a, b, a] {
            m.exchanges.push(Exchange {
                started_at: 1,
                method: "GET".into(),
                url: "https://example.com/".into(),
                request_headers: vec![],
                request_body: None,
                status: 200,
                response_headers: vec![],
                response_body: Some(body),
                body_note: None,
            });
        }
        let mut want = vec![a, b];
        want.sort();
        assert_eq!(m.blobs(), want);
        assert_eq!(Manifest::from_bytes(&m.to_bytes().unwrap()).unwrap(), m);
    }
}
