// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Admin API client, used by the command-line tool (and later the console).
//!
//! A [`Client`] talks to one of the server's two doors ([`Target`]):
//!
//! - the local door, plain HTTP on loopback with the admin token from the
//!   server's data folder ([`Target::local`]);
//! - the remote door, HTTPS with this device's client certificate from a
//!   [`Profile`] written by [`pair`].
//!
//! The client is blocking: one request per connection, small JSON bodies.
//! It checks the server's certificate against the admin CA in the profile
//! only; no system roots are used. (The WebSocket for live events comes
//! with the console.)

mod pair;
mod profile;
mod wire;

use std::net::SocketAddr;
use std::path::Path;

use ferovault_api as api;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use pair::pair;
pub use profile::Profile;

/// Why a request failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The server answered with an error.
    #[error("{message} (HTTP {status})")]
    Api {
        /// The HTTP status.
        status: u16,
        /// The server's message.
        message: String,
    },
    /// The network, a file, or TLS.
    #[error("{0}")]
    Io(String),
    /// An answer that is not what the API promises.
    #[error("the server's answer: {0}")]
    Answer(String),
    /// Pairing failed on the device's side.
    #[error("pairing: {0}")]
    Pairing(String),
}

impl Error {
    /// The HTTP status, for an API error.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// A result with [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Which door, and how to prove who we are.
#[derive(Clone)]
pub enum Target {
    /// The local door: HTTP on loopback with the admin token.
    Local {
        /// The door's address (`[api] listen`).
        addr: SocketAddr,
        /// The admin token.
        token: String,
    },
    /// The remote door with a paired device's certificate.
    Remote(Box<Profile>),
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local { addr, .. } => write!(f, "local door {addr}"),
            Self::Remote(p) => write!(f, "remote door {} as {}", p.server, p.device.name),
        }
    }
}

impl Target {
    /// The local door at `addr`, with the token from `data_dir`.
    pub fn local(addr: SocketAddr, data_dir: &Path) -> Result<Self> {
        let p = data_dir.join(api::TOKEN_FILE);
        let token = std::fs::read_to_string(&p)
            .map_err(|e| Error::Io(format!("{}: {e}", p.display())))?
            .trim()
            .to_string();
        Ok(Self::Local { addr, token })
    }
}

/// Set `FEROVAULT_CLIENT_TRACE` to a file name to have every request's
/// method and path template (as in [`api::ENDPOINTS`]) appended to it.
/// The tests use this to check that the command line calls every path.
fn trace(method: &str, template: &str) {
    if let Some(f) = std::env::var_os("FEROVAULT_CLIENT_TRACE") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(f)
        {
            let _ = writeln!(f, "{method} {template}");
        }
    }
}

/// An admin API client.
#[derive(Clone, Debug)]
pub struct Client {
    target: Target,
}

/// Percent-encode a query value or path segment.
fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn query(path: &str, q: &[(&str, Option<String>)]) -> String {
    let parts: Vec<String> = q
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", enc(v))))
        .collect();
    if parts.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", parts.join("&"))
    }
}

const NONE: Option<&()> = None;

impl Client {
    /// A client for `target`.
    pub fn new(target: Target) -> Self {
        Self { target }
    }

    /// The door it talks to.
    pub fn target(&self) -> &Target {
        &self.target
    }

    fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        template: &str,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<T> {
        trace(method, template);
        let body = body
            .map(|b| serde_json::to_vec(b).expect("a request serialises"))
            .unwrap_or_default();
        let r = wire::request(
            &self.target,
            method,
            &format!("{}{path}", api::PREFIX),
            &body,
        )?;
        if !(200..300).contains(&r.status) {
            let message = serde_json::from_slice::<api::ApiError>(&r.body)
                .map(|e| e.error)
                .unwrap_or_else(|_| String::from_utf8_lossy(&r.body).into_owned());
            return Err(Error::Api {
                status: r.status,
                message,
            });
        }
        let b: &[u8] = if r.body.is_empty() { b"null" } else { &r.body };
        serde_json::from_slice(b).map_err(|e| Error::Answer(e.to_string()))
    }

    /// `GET /status`.
    pub fn status(&self) -> Result<api::Status> {
        self.call("GET", "/status", "/status", NONE)
    }

    /// `POST /proxy/start`.
    pub fn proxy_start(&self) -> Result<api::ProxyStatus> {
        self.call("POST", "/proxy/start", "/proxy/start", NONE)
    }

    /// `POST /proxy/stop`.
    pub fn proxy_stop(&self) -> Result<api::ProxyStatus> {
        self.call("POST", "/proxy/stop", "/proxy/stop", NONE)
    }

    /// `GET /mode`.
    pub fn mode(&self) -> Result<api::Mode> {
        self.call("GET", "/mode", "/mode", NONE)
    }

    /// `PUT /mode`.
    pub fn set_mode(&self, m: api::Mode) -> Result<api::Mode> {
        self.call("PUT", "/mode", "/mode", Some(&m))
    }

    /// `GET /captures`: one page, newest first.
    pub fn captures(
        &self,
        before: Option<i64>,
        prefix: Option<&str>,
        limit: Option<usize>,
    ) -> Result<api::CapturePage> {
        let path = query(
            "/captures",
            &[
                ("before", before.map(|b| b.to_string())),
                ("prefix", prefix.map(str::to_string)),
                ("limit", limit.map(|l| l.to_string())),
            ],
        );
        self.call("GET", "/captures", &path, NONE)
    }

    /// `GET /captures/{id}`.
    pub fn capture(&self, id: i64) -> Result<api::Capture> {
        self.call("GET", "/captures/{id}", &format!("/captures/{id}"), NONE)
    }

    /// `DELETE /captures/{id}`: to the trash.
    pub fn trash(&self, id: i64) -> Result<api::Capture> {
        self.call("DELETE", "/captures/{id}", &format!("/captures/{id}"), NONE)
    }

    /// `POST /captures/{id}/restore`.
    pub fn restore(&self, id: i64) -> Result<api::Capture> {
        let path = format!("/captures/{id}/restore");
        self.call("POST", "/captures/{id}/restore", &path, NONE)
    }

    /// `POST /marks`.
    pub fn mark(&self, m: &api::MarkRequest) -> Result<api::MarkResult> {
        self.call("POST", "/marks", "/marks", Some(m))
    }

    /// `GET /devices`.
    pub fn devices(&self) -> Result<Vec<api::Device>> {
        self.call("GET", "/devices", "/devices", NONE)
    }

    /// `POST /devices/pairing`: a one-time code for a new device.
    pub fn pairing_code(&self, name: &str, role: api::Role) -> Result<api::PairingCode> {
        let r = api::PairingRequest {
            name: name.into(),
            role,
        };
        self.call("POST", "/devices/pairing", "/devices/pairing", Some(&r))
    }

    /// `DELETE /devices/pairing`: cancel the waiting code. False if none.
    pub fn cancel_pairing(&self) -> Result<bool> {
        match self.call::<()>("DELETE", "/devices/pairing", "/devices/pairing", NONE) {
            Ok(()) => Ok(true),
            Err(Error::Api { status: 404, .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `POST /devices/{id}/revoke`.
    pub fn revoke(&self, id: &str) -> Result<api::Device> {
        let path = format!("/devices/{}/revoke", enc(id));
        self.call("POST", "/devices/{id}/revoke", &path, NONE)
    }

    /// `GET /audit`: one page, newest first.
    pub fn audit(&self, before: Option<u64>, limit: Option<usize>) -> Result<api::AuditPage> {
        let path = query(
            "/audit",
            &[
                ("before", before.map(|b| b.to_string())),
                ("limit", limit.map(|l| l.to_string())),
            ],
        );
        self.call("GET", "/audit", &path, NONE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_are_encoded() {
        assert_eq!(
            enc("https://a.example/x y"),
            "https%3A%2F%2Fa.example%2Fx%20y"
        );
        assert_eq!(query("/a", &[("x", None)]), "/a");
        assert_eq!(
            query("/a", &[("x", Some("1".into())), ("y", Some("a b".into()))]),
            "/a?x=1&y=a%20b"
        );
    }
}
