// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! URL normalisation and the wildcard (`*`, `**`) and `re:` matchers used by
//! archive rules and replay.
//!
//! # Two forms of a URL
//!
//! - [`canonical`] gives the form that means the same to every server:
//!   lower-case scheme and host, IDN hosts in punycode, default port and
//!   fragment removed, dot segments resolved, percent escapes normalised.
//!   Query order is kept. The exact replay tier and the store use it.
//! - [`CanonicalUrl::normalised`] goes further, for the normalised replay
//!   tier and for rule matching: tracking parameters and cache-busters are
//!   removed and the query is sorted by key. See [`ParamLists`].
//!
//! Both are idempotent: applying them twice gives the same result as once.
//!
//! # Patterns
//!
//! A [`Pattern`] is a wildcard pattern, or a regular expression after `re:`.
//!
//! A wildcard pattern has the shape of a URL, `scheme://host/path?query`,
//! and each part is matched on its own:
//!
//! | Part | `*` matches | `**` matches | When left out |
//! | --- | --- | --- | --- |
//! | scheme | the scheme | the scheme | `http` and `https` |
//! | host (with `:port`) | one label, no `.` | several labels | not allowed |
//! | path | one segment, no `/` | any number of segments | any path |
//! | query | anything | anything | any query, or none |
//!
//! - `https://*.example.com/advisories/**` matches pages under
//!   `/advisories/` on any direct subdomain of example.com.
//! - `example.com` matches every page on example.com, over http or https.
//! - A pattern can start with `**` to leave out scheme and host:
//!   `**/login*` matches any page whose last path segment starts with
//!   `login`, on any host. `**?*sort=*` matches any URL whose query contains
//!   `sort=`.
//! - The query is matched as one string after sorting, so `*` there crosses
//!   `&`.
//! - `\` makes the next character literal, for example `\*`.
//! - Host letters are compared without case; path and query with case.
//! - A host without a port matches only the scheme's default port; use
//!   `example.com:*` for any port. Non-ASCII host labels are converted to
//!   punycode, so write them as whole labels.
//!
//! A `re:` pattern is a regular expression searched for anywhere in the
//! URL; anchor it with `^` and `$` to match the whole URL.
//!
//! Patterns are meant to be matched against the normalised URL.

mod canon;
mod params;
mod pattern;

pub use canon::{CanonicalUrl, canonical};
pub use params::{ParamKind, ParamLists};
pub use pattern::Pattern;

/// Errors from parsing URLs and patterns.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The URL could not be parsed.
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    /// Only http, https, ws and wss URLs are archived.
    #[error("unsupported scheme {0:?}")]
    UnsupportedScheme(String),
    /// The pattern is empty or has no host part.
    #[error("invalid pattern {pattern:?}: {reason}")]
    InvalidPattern {
        /// The pattern as given.
        pattern: String,
        /// What is wrong with it.
        reason: String,
    },
}

/// Result with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;
