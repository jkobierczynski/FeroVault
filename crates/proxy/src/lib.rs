// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The intercepting proxy, recorder (step 1e) and replay (step 1f).
//!
//! - Only hosts that a record pattern could match are decrypted, never a
//!   host on the never-intercept list or a known tracker. Every other
//!   `CONNECT` is a raw tunnel to the real host.
//! - Upstream certificates are checked strictly, by the operating system's
//!   verifier by default. A failure is shown to the browser as a FeroVault
//!   error page; the site's content is never shown under FeroVault's
//!   certificate without a valid upstream certificate.
//! - Responses stream to the browser as they arrive. A copy (up to
//!   [`ProxyConfig::max_body`]) is kept and written to the store when the
//!   body ends. Bodies are stored as received, still content-encoded.
//! - Cookies, `Authorization` headers and password fields are removed
//!   before storage. Captures that looked logged in are marked private.
//! - A capture whose final page is a bot challenge or block page is marked
//!   failed.
//!
//! - Replay answers each request from the first matching tier (exact,
//!   normalised, per-site, image variant), then empty answers offline,
//!   then "not archived". Every replayed response carries
//!   `x-ferovault-capture`, `x-ferovault-captured-at` and
//!   `x-ferovault-tier`.
//! - In Offline and Time travel mode nothing reaches the network: no
//!   upstream request, no tunnel, no WebSocket, no other protocol, and so no
//!   DNS lookup either.
//!
//! Upstream TLS uses aws-lc-rs.

mod challenge;
mod config;
mod freeze;
mod handler;
mod index;
mod keys;
mod mode;
mod recorder;
mod replay;
mod server;
mod strip;
mod tee;
mod trackers;
mod upstream;

pub use challenge::decode_prefix;
pub use challenge::detect as detect_challenge;
pub use config::{ProxyConfig, Upstream};
pub use ferovault_rules as rules;
pub use handler::CRAWLER_HEADER;
pub use mode::Mode;
pub use server::{ReplayStats, RunningProxy};
pub use trackers::{DEFAULT_TRACKERS, Trackers};

/// Errors from starting the proxy.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// TLS configuration.
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
    /// The proxy library.
    #[error("proxy: {0}")]
    Proxy(hudsucker::Error),
    /// Socket.
    #[error("socket: {0}")]
    Io(std::io::Error),
    /// Building the replay index from the store.
    #[error("replay index: {0}")]
    Index(String),
}
