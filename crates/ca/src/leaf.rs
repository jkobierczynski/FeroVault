// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Leaf certificates for intercepted hosts, cached in memory.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use rustls_pki_types::{CertificateDer, DnsName, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

use crate::{Authority, Error, Result, random};

/// Settings for a [`LeafCache`].
#[derive(Clone, Copy, Debug)]
pub struct LeafOptions {
    /// Number of hosts kept. The least recently used is dropped first.
    pub capacity: usize,
    /// How long a new leaf is valid (never past the CA's end).
    pub validity: Duration,
    /// A cached leaf with less than this left is issued again.
    pub renew_before: Duration,
}

impl Default for LeafOptions {
    fn default() -> Self {
        Self {
            capacity: 1024,
            validity: Duration::days(30),
            renew_before: Duration::days(7),
        }
    }
}

/// A leaf certificate with its chain and key, ready for a TLS server.
#[derive(Debug)]
pub struct Leaf {
    /// The leaf, then the CA.
    pub chain: Vec<CertificateDer<'static>>,
    /// End of the leaf's validity.
    pub not_after: OffsetDateTime,
    key: Arc<PrivatePkcs8KeyDer<'static>>,
}

impl Leaf {
    /// The private key. All leaves of one cache share it; it exists only in
    /// memory.
    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key.clone_key())
    }
}

/// Issues leaf certificates signed by an [`Authority`] and caches them by
/// host.
pub struct LeafCache {
    ca: Arc<Authority>,
    key: KeyPair,
    key_der: Arc<PrivatePkcs8KeyDer<'static>>,
    opts: LeafOptions,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    tick: u64,
    map: HashMap<String, (Arc<Leaf>, u64)>,
    issued: u64,
}

impl LeafCache {
    /// A cache with a fresh leaf key.
    pub fn new(ca: Arc<Authority>, opts: LeafOptions) -> Result<Self> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let key_der = Arc::new(PrivatePkcs8KeyDer::from(key.serialize_der()));
        Ok(Self {
            ca,
            key,
            key_der,
            opts: LeafOptions {
                capacity: opts.capacity.max(1),
                ..opts
            },
            inner: Mutex::new(Inner::default()),
        })
    }

    /// The leaf for `host`: a DNS name or an IP address (IPv6 with or
    /// without brackets). Names are compared without case and without a
    /// trailing dot.
    pub fn get(&self, host: &str) -> Result<Arc<Leaf>> {
        self.get_at(host, OffsetDateTime::now_utc())
    }

    /// [`get`](Self::get) at a given time.
    pub fn get_at(&self, host: &str, now: OffsetDateTime) -> Result<Arc<Leaf>> {
        let (key, san) = parse_host(host)?;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.tick += 1;
        let tick = inner.tick;
        if let Some((leaf, used)) = inner.map.get_mut(&key)
            && leaf.not_after - now > self.opts.renew_before
        {
            *used = tick;
            return Ok(leaf.clone());
        }
        // Issued under the lock: it takes well under a millisecond, and two
        // requests for a new host then share one leaf.
        let leaf = Arc::new(self.issue(&key, san, now)?);
        inner.issued += 1;
        if inner.map.len() >= self.opts.capacity && !inner.map.contains_key(&key) {
            let oldest = inner
                .map
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                inner.map.remove(&k);
            }
        }
        inner.map.insert(key, (leaf.clone(), tick));
        Ok(leaf)
    }

    /// Number of hosts in the cache.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .len()
    }

    /// True if no host is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of leaves issued so far.
    pub fn issued(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).issued
    }

    fn issue(&self, name: &str, san: SanType, now: OffsetDateTime) -> Result<Leaf> {
        let ca_end = self.ca.cert().not_after();
        let not_after = (now + self.opts.validity).min(ca_end);
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        // Clients use the alternative name; the common name is only shown,
        // and may be at most 64 characters.
        if name.len() <= 64 {
            dn.push(DnType::CommonName, name);
        }
        params.distinguished_name = dn;
        params.subject_alt_names = vec![san];
        let mut serial = random(16);
        serial[0] &= 0x7f;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.not_before = now - Duration::hours(1);
        params.not_after = not_after;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&self.key, self.ca.issuer())?;
        Ok(Leaf {
            chain: vec![cert.der().clone(), self.ca.cert().der().clone()],
            not_after,
            key: self.key_der.clone(),
        })
    }
}

/// The cache key and the alternative name for a host.
fn parse_host(host: &str) -> Result<(String, SanType)> {
    let bad = || Error::InvalidHost(host.to_owned());
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok((ip.to_string(), SanType::IpAddress(ip)));
    }
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err(bad());
    }
    // A dotted-decimal string is an IP address or nothing.
    if name.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(bad());
    }
    DnsName::try_from(name.as_str()).map_err(|_| bad())?;
    let ia5 = name.as_str().try_into().map_err(|_| bad())?;
    Ok((name, SanType::DnsName(ia5)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(parse_host("Example.COM.").unwrap().0, "example.com");
        assert_eq!(parse_host("[::1]").unwrap().0, "::1");
        assert_eq!(parse_host("::1").unwrap().0, "::1");
        assert_eq!(parse_host("10.0.0.1").unwrap().0, "10.0.0.1");
        assert_eq!(
            parse_host("xn--bcher-kva.example").unwrap().0,
            "xn--bcher-kva.example"
        );
        for bad in [
            "",
            ".",
            "a b",
            "bücher.example",
            "1.2.3",
            "a..b",
            "-a.example",
            "a/b",
            "[x]",
        ] {
            assert!(parse_host(bad).is_err(), "{bad:?}");
        }
        assert!(parse_host(&format!("{}.example", "a".repeat(64))).is_err());
    }
}
