// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Types of the versioned admin API, shared by the server and the client.
//!
//! Every path starts with [`PREFIX`]. Requests and answers are JSON. A
//! failed request answers with an HTTP error status and an [`ApiError`].
//!
//! | Method and path | Body | Answer |
//! | --- | --- | --- |
//! | `GET /api/v1/status` | | [`Status`] |
//! | `POST /api/v1/proxy/start` | | [`ProxyStatus`] |
//! | `POST /api/v1/proxy/stop` | | [`ProxyStatus`] |
//! | `GET /api/v1/mode` | | [`Mode`] |
//! | `PUT /api/v1/mode` | [`Mode`] | [`Mode`] |
//! | `GET /api/v1/captures?before=&prefix=&limit=` | | [`CapturePage`] |
//! | `GET /api/v1/captures/{id}` | | [`Capture`] |
//! | `DELETE /api/v1/captures/{id}` | | [`Capture`] (now in the trash) |
//! | `POST /api/v1/captures/{id}/restore` | | [`Capture`] |
//! | `POST /api/v1/marks` | [`MarkRequest`] | [`MarkResult`] |
//!
//! Until pairing exists (step 1i), the API listens on loopback only and
//! every request needs `Authorization: Bearer <token>`, with the token
//! from the server's [`TOKEN_FILE`] in its data folder.

use serde::{Deserialize, Serialize};

/// The API version in every path.
pub const VERSION: &str = "v1";

/// The start of every path.
pub const PREFIX: &str = "/api/v1";

/// The file in the server's data folder that holds the local admin token.
pub const TOKEN_FILE: &str = "admin.token";

/// The most captures one page of a list holds.
pub const MAX_PAGE: usize = 1000;

/// The page size when a request names none.
pub const DEFAULT_PAGE: usize = 100;

/// The body of every error answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// What went wrong, for a person.
    pub error: String,
}

/// `GET /status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The server's version.
    pub version: String,
    /// Seconds since the server started.
    pub uptime_s: u64,
    /// The proxy.
    pub proxy: ProxyStatus,
    /// The store.
    pub store: StoreStatus,
}

/// Whether the proxy runs, and where.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatus {
    /// True while the proxy accepts connections.
    pub running: bool,
    /// The address it listens on (or will, once started).
    pub listen: String,
    /// The current mode.
    pub mode: Mode,
    /// Captures written since the proxy last started.
    pub captures_written: u64,
    /// Requests not recorded since the proxy last started, because the
    /// free-space reserve stopped recording.
    #[serde(default)]
    pub not_recorded_reserve: u64,
}

/// Store figures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStatus {
    /// Captures, the trash included.
    pub captures: u64,
    /// Stored (compressed) bytes of the blobs that captures need.
    pub stored_bytes: u64,
    /// Captures in the trash.
    pub trashed: u64,
    /// Available bytes on the store's volume.
    pub free_bytes: u64,
    /// The free-space reserve in bytes (0: off).
    pub reserve_bytes: u64,
    /// False while the reserve stops recording.
    pub recording: bool,
}

/// A proxy mode (DESIGN, Proxy modes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Mode {
    /// Fetched live, recorded if a rule matches.
    Live,
    /// Live, or the archived copy if the site fails.
    LiveWithFallback,
    /// From the archive if it is there, otherwise live.
    ArchiveFirst,
    /// Only from the archive.
    Offline,
    /// Only from the archive, as of a time.
    TimeTravel {
        /// Milliseconds since the Unix epoch.
        as_of: i64,
    },
}

/// One capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    /// Its id.
    pub id: i64,
    /// The page URL.
    pub page_url: String,
    /// When it was taken, milliseconds since the Unix epoch.
    pub captured_at: i64,
    /// True when it is pinned.
    pub pinned: bool,
    /// When it went to the trash, if it is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<i64>,
}

/// `GET /captures`: newest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturePage {
    /// This page's captures.
    pub captures: Vec<Capture>,
    /// Pass as `before` for the next page; absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<i64>,
}

/// `POST /marks`: fetch a page now and record it with the files its HTML
/// names, whether a rule covers it or not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkRequest {
    /// The page, http or https.
    pub url: String,
    /// Allow the page and its files on private network addresses.
    #[serde(default)]
    pub private_network: bool,
}

/// What a mark did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkResult {
    /// The capture written; absent when nothing was recorded (the page is
    /// on the never-intercept or never-archive list, or a tracker).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<Capture>,
    /// The page's HTTP status.
    pub status: u16,
    /// Files fetched for the page.
    pub files: u64,
    /// Files that could not be fetched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<MarkFailure>,
    /// Files on private network addresses, not fetched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private: Vec<String>,
    /// Files past the limit per page, not fetched.
    #[serde(default)]
    pub skipped: u64,
}

/// A file a mark could not fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkFailure {
    /// The file.
    pub url: String,
    /// Why.
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_as_json() {
        let cases = [
            (Mode::Live, r#"{"mode":"live"}"#),
            (Mode::LiveWithFallback, r#"{"mode":"live-with-fallback"}"#),
            (Mode::ArchiveFirst, r#"{"mode":"archive-first"}"#),
            (Mode::Offline, r#"{"mode":"offline"}"#),
            (
                Mode::TimeTravel { as_of: 5 },
                r#"{"mode":"time-travel","as_of":5}"#,
            ),
        ];
        for (m, j) in cases {
            assert_eq!(serde_json::to_string(&m).unwrap(), j);
            assert_eq!(serde_json::from_str::<Mode>(j).unwrap(), m);
        }
        assert!(serde_json::from_str::<Mode>(r#"{"mode":"time-travel"}"#).is_err());
        assert!(serde_json::from_str::<Mode>(r#"{"mode":"nope"}"#).is_err());
    }
}
