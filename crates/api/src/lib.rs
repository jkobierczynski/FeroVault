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
//! | `GET /api/v1/devices` | | [`Vec<Device>`] |
//! | `POST /api/v1/devices/pairing` | [`PairingRequest`] | [`PairingCode`] |
//! | `DELETE /api/v1/devices/pairing` | | |
//! | `POST /api/v1/devices/{id}/revoke` | | [`Device`] |
//! | `GET /api/v1/audit?before=&limit=` | | [`AuditPage`] |
//! | `POST /api/v1/pair/start` | [`PairStart`] | [`PairStarted`] |
//! | `POST /api/v1/pair/finish` | [`PairFinish`] | [`Paired`] |
//!
//! The API has two doors.
//!
//! - **Local.** Plain HTTP on a loopback address. Every request needs
//!   an `Authorization` header, `Bearer` and the token from the server's
//!   [`TOKEN_FILE`] in its data folder, and acts as an administrator. This
//!   door always works, even when every paired device is lost.
//! - **Remote** (`[api] remote` in the server config). HTTPS on a private
//!   address, with a certificate from the server's admin CA. A paired
//!   device shows its client certificate, or (the browser extension) sends
//!   its device token as a bearer token from the extension's own origin.
//!   The two `pair` paths need neither: they are how a device gets its
//!   certificate or token, with a one-time code (`ferovault_pairing`).
//!
//! Each path needs a [`Role`]; see the server's role table.

use serde::{Deserialize, Serialize};

/// The API version in every path.
pub const VERSION: &str = "v1";

/// The start of every path.
pub const PREFIX: &str = "/api/v1";

/// The file in the server's data folder that holds the local admin token.
pub const TOKEN_FILE: &str = "admin.token";

/// Every method and path of this version, as the server routes them
/// (`{id}` stands for a path parameter). Tests check that the server
/// routes each one and that the command-line tool calls each one.
pub const ENDPOINTS: &[(&str, &str)] = &[
    ("GET", "/status"),
    ("POST", "/proxy/start"),
    ("POST", "/proxy/stop"),
    ("GET", "/mode"),
    ("PUT", "/mode"),
    ("GET", "/captures"),
    ("GET", "/captures/{id}"),
    ("DELETE", "/captures/{id}"),
    ("POST", "/captures/{id}/restore"),
    ("POST", "/marks"),
    ("GET", "/devices"),
    ("POST", "/devices/pairing"),
    ("DELETE", "/devices/pairing"),
    ("POST", "/devices/{id}/revoke"),
    ("GET", "/audit"),
    ("POST", "/pair/start"),
    ("POST", "/pair/finish"),
];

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

/// What a device may do. Each role may do everything the one before it may.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Read status and captures.
    Viewer,
    /// Also mark pages and set the mode; the browser extension's role. It
    /// cannot delete or change limits.
    Archiver,
    /// Everything: delete, start and stop the proxy, devices, the audit log.
    Admin,
}

/// How a device proves who it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceKind {
    /// A TLS client certificate from the admin CA.
    Certificate,
    /// A bearer token, accepted only from the browser extension origin it
    /// paired from.
    Token,
}

/// A paired device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// The device's id.
    pub id: String,
    /// A name for people.
    pub name: String,
    /// What it may do.
    pub role: Role,
    /// How it proves who it is.
    pub kind: DeviceKind,
    /// For a token device, the extension origin it must send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// When it paired (ms since 1970).
    pub paired_at: i64,
    /// When it was revoked (ms since 1970).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
}

/// `POST /devices/pairing`: make a one-time code for a new device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingRequest {
    /// The device's name.
    pub name: String,
    /// Its role.
    pub role: Role,
}

/// A one-time pairing code. A new code replaces one not yet used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCode {
    /// The code to enter on the device: 8 digits.
    pub code: String,
    /// When it stops working (ms since 1970).
    pub expires_at: i64,
    /// Where the device connects (the remote door), if it is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
}

/// `POST /pair/start`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairStart {
    /// The device's SPAKE2 message, hex.
    pub msg: String,
}

/// The server's answer to [`PairStart`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairStarted {
    /// Names this exchange in [`PairFinish`].
    pub session: String,
    /// The server's SPAKE2 message, hex.
    pub msg: String,
}

/// `POST /pair/finish`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairFinish {
    /// From [`PairStarted`].
    pub session: String,
    /// A certificate request (PEM) for a certificate device; absent for
    /// a token device (the browser extension, which must send its Origin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csr: Option<String>,
    /// The device's confirmation over [`PairFinish::confirmed`], hex.
    pub confirm: String,
}

impl PairFinish {
    /// The bytes the device's confirmation covers.
    pub fn confirmed(session: &str, csr: Option<&str>) -> Vec<u8> {
        format!("{session}\n{}", csr.unwrap_or("")).into_bytes()
    }
}

/// The server's answer to [`PairFinish`]. Check [`Paired::confirm`]
/// before trusting anything in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paired {
    /// The new device.
    pub device: Device,
    /// The device certificate (PEM), for a certificate device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// The device token, for a token device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The admin CA certificate (PEM): trust it for this server.
    pub ca: String,
    /// The server's confirmation over [`Paired::confirmed`], hex.
    pub confirm: String,
}

impl Paired {
    /// The bytes the server's confirmation covers.
    pub fn confirmed(&self) -> Vec<u8> {
        format!(
            "{}\n{:?}\n{}\n{}\n{}",
            self.device.id,
            self.device.role,
            self.certificate.as_deref().unwrap_or(""),
            self.token.as_deref().unwrap_or(""),
            self.ca
        )
        .into_bytes()
    }
}

/// One line of the audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Its number, counting from 1.
    pub seq: u64,
    /// When (ms since 1970).
    pub at: i64,
    /// The device's id, "local" for the local door, or "" when unknown.
    pub device: String,
    /// The device's name.
    pub name: String,
    /// What was done, for example "DELETE /api/v1/captures/7", "paired" or
    /// "refused: revoked".
    pub action: String,
    /// The HTTP status of the answer.
    pub status: u16,
    /// More, for some actions (the new device when pairing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// `GET /audit`: newest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    /// The entries.
    pub entries: Vec<AuditEntry>,
    /// Pass as `before` for the next page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_endpoint_list_matches_the_table_above() {
        let src = include_str!("lib.rs");
        let mut table: Vec<(String, String)> = src
            .lines()
            .filter_map(|l| l.strip_prefix("//! | `"))
            .filter_map(|l| l.split('`').next())
            .filter_map(|l| {
                let (m, p) = l.split_once(' ')?;
                let p = p.split('?').next()?.strip_prefix(PREFIX)?;
                Some((m.to_string(), p.to_string()))
            })
            .collect();
        let mut list: Vec<(String, String)> = ENDPOINTS
            .iter()
            .map(|(m, p)| (m.to_string(), p.to_string()))
            .collect();
        table.sort();
        list.sort();
        assert_eq!(table, list);
    }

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
