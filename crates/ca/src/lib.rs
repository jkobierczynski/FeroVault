// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The interception certificate authority, leaf certificates and installation
//! into the operating system's certificate stores.
//!
//! - [`Authority`] is the CA. It is generated once on the server and its
//!   private key never leaves it. The key is stored as encrypted PKCS#8
//!   (scrypt and AES-256-CBC, readable with `openssl pkcs8`). The password
//!   is a random secret in a separate file, kept outside the data folder
//!   (see [`CaFiles`]).
//! - [`LeafCache`] issues and caches the per-host certificates the proxy
//!   shows to the browser.
//! - [`CaCert`] is the public half. The [`trust`] module installs it into,
//!   checks it in and removes it from certificate stores; it never needs the
//!   key. [`firefox`] finds Firefox profiles and says whether each one
//!   trusts the CA.
//!
//! All certificates use ECDSA P-256 with SHA-256.

pub mod admin;
mod authority;
mod error;
mod files;
pub mod firefox;
mod leaf;
pub mod trust;

pub use authority::{Authority, CaCert};
pub use error::{Error, Result};
pub use files::CaFiles;
pub use leaf::{Leaf, LeafCache, LeafOptions};

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// `len` random bytes from the operating system.
pub(crate) fn random(len: usize) -> Vec<u8> {
    use ring::rand::SecureRandom;
    let mut v = vec![0u8; len];
    ring::rand::SystemRandom::new()
        .fill(&mut v)
        .expect("the operating system's random source failed");
    v
}
