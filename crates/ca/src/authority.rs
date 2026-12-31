// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The CA certificate and key.

use std::fs;
use std::path::Path;

use pkcs8::der::Decode;
use pkcs8::der::pem::LineEnding;
use pkcs8::{EncryptedPrivateKeyInfoRef, PrivateKeyInfoRef};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SerialNumber,
};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::error::io;
use crate::files::write_new;
use crate::{CaFiles, Error, Result, hex, random};

/// How long a new CA is valid.
pub const CA_VALIDITY: Duration = Duration::days(10 * 365);

/// The public half of a CA: the certificate and facts read from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaCert {
    der: CertificateDer<'static>,
    name: String,
    sha1: [u8; 20],
    sha256: [u8; 32],
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    public_key: Vec<u8>,
}

impl CaCert {
    /// Read a CA certificate from DER. It must be a CA certificate.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let (rest, x) =
            x509_parser::parse_x509_certificate(der).map_err(|e| Error::Cert(e.to_string()))?;
        if !rest.is_empty() {
            return Err(Error::Cert("trailing data after the certificate".into()));
        }
        let is_ca = x
            .basic_constraints()
            .map_err(|e| Error::Cert(e.to_string()))?
            .is_some_and(|b| b.value.ca);
        if !is_ca {
            return Err(Error::Cert("not a CA certificate".into()));
        }
        let name = x
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .ok_or_else(|| Error::Cert("no common name".into()))?
            .to_owned();
        let time = |t: x509_parser::time::ASN1Time| {
            OffsetDateTime::from_unix_timestamp(t.timestamp())
                .map_err(|e| Error::Cert(e.to_string()))
        };
        let digest = |alg| ring::digest::digest(alg, der);
        Ok(Self {
            name,
            sha1: digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY)
                .as_ref()
                .try_into()
                .expect("SHA-1 is 20 bytes"),
            sha256: digest(&ring::digest::SHA256)
                .as_ref()
                .try_into()
                .expect("SHA-256 is 32 bytes"),
            not_before: time(x.validity().not_before)?,
            not_after: time(x.validity().not_after)?,
            public_key: x.public_key().subject_public_key.data.to_vec(),
            der: CertificateDer::from(der.to_vec()),
        })
    }

    /// Read the first certificate of a PEM text.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .map_err(|e| Error::Cert(format!("PEM: {e}")))?;
        if p.label != "CERTIFICATE" {
            return Err(Error::Cert(format!("PEM label {:?}", p.label)));
        }
        Self::from_der(&p.contents)
    }

    /// Read a PEM certificate file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let pem = fs::read_to_string(path).map_err(io(path))?;
        Self::from_pem(&pem)
    }

    /// The certificate, DER.
    pub fn der(&self) -> &CertificateDer<'static> {
        &self.der
    }

    /// The certificate, PEM.
    pub fn pem(&self) -> String {
        let b64 = base64_encode(&self.der);
        let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            s.push('\n');
        }
        s.push_str("-----END CERTIFICATE-----\n");
        s
    }

    /// The subject common name, for example `FeroVault CA (vault, 1a2b3c4d)`.
    /// It differs between CAs, so stores that need a nickname use it.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// SHA-1 of the DER, as Windows and macOS identify certificates.
    pub fn sha1(&self) -> [u8; 20] {
        self.sha1
    }

    /// SHA-256 of the DER, the fingerprint shown to users.
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// SHA-256 as upper-case hex pairs separated by colons.
    pub fn fingerprint(&self) -> String {
        self.sha256
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Start of the validity period.
    pub fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    /// End of the validity period.
    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }
}

/// The certificate authority: certificate plus signing key.
pub struct Authority {
    cert: CaCert,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("cert", &self.cert.name)
            .finish_non_exhaustive()
    }
}

impl Authority {
    /// Generate a CA in memory. `label` names the server in the CA's common
    /// name, so that a user who sees the certificate knows where it is from.
    pub fn generate(label: &str, now: OffsetDateTime) -> Result<Self> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut serial = random(16);
        serial[0] &= 0x7f;
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            format!("FeroVault CA ({label}, {})", hex(&serial[..4])),
        );
        dn.push(DnType::OrganizationName, "FeroVault");
        let mut params = CertificateParams::default();
        params.distinguished_name = dn;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.not_before = now - Duration::days(1);
        params.not_after = now + CA_VALIDITY;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key)?;
        Self::from_parts(cert.der(), key)
    }

    fn from_parts(der: &[u8], key: KeyPair) -> Result<Self> {
        let cert = CaCert::from_der(der)?;
        if key.public_key_raw() != cert.public_key.as_slice() {
            return Err(Error::KeyMismatch);
        }
        let issuer = Issuer::from_ca_cert_der(cert.der(), key)?;
        Ok(Self { cert, issuer })
    }

    /// Generate a CA and write it: the secret first, then the key, and the
    /// certificate last. Refuses if any of the files exists.
    pub fn create(files: &CaFiles, label: &str) -> Result<Self> {
        for p in [files.secret.clone(), files.key(), files.cert()] {
            if p.exists() {
                return Err(Error::Exists(p));
            }
        }
        files.prepare()?;
        let ca = Self::generate(label, OffsetDateTime::now_utc())?;
        let secret = Zeroizing::new(hex(&random(32)));
        write_new(&files.secret, format!("{}\n", *secret).as_bytes(), true)?;
        write_new(
            &files.key(),
            ca.encrypted_key_pem(&secret)?.as_bytes(),
            true,
        )?;
        write_new(&files.cert(), ca.cert.pem().as_bytes(), false)?;
        Ok(ca)
    }

    /// Load the CA. Fails with [`Error::Missing`] when none of the files
    /// exist and [`Error::Incomplete`] when only some do.
    pub fn load(files: &CaFiles) -> Result<Self> {
        let present = [files.secret.clone(), files.key(), files.cert()].map(|p| p.exists());
        match present {
            [false, false, false] => return Err(Error::Missing(files.dir())),
            [true, true, true] => {}
            _ => {
                return Err(Error::Incomplete(format!(
                    "secret {}, key {}, certificate {}; remove them and create a new CA",
                    have(present[0]),
                    have(present[1]),
                    have(present[2]),
                )));
            }
        }
        files.check_secret_outside()?;
        let secret = Zeroizing::new(files.read_secret()?);
        let key_path = files.key();
        let pem = fs::read_to_string(&key_path).map_err(io(&key_path))?;
        let (label, der) =
            pkcs8::der::pem::decode_vec(pem.as_bytes()).map_err(|e| Error::Key(e.to_string()))?;
        if label != "ENCRYPTED PRIVATE KEY" {
            return Err(Error::Key(format!("PEM label {label:?}")));
        }
        let enc =
            EncryptedPrivateKeyInfoRef::from_der(&der).map_err(|e| Error::Key(e.to_string()))?;
        let plain = enc
            .decrypt(secret.as_bytes())
            .map_err(|_| Error::Key("cannot decrypt: wrong secret or damaged key".into()))?;
        let key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(plain.as_bytes()),
            &PKCS_ECDSA_P256_SHA256,
        )
        .map_err(|e| Error::Key(e.to_string()))?;
        let cert = CaCert::from_file(&files.cert())?;
        Self::from_parts(cert.der(), key)
    }

    /// Remove the CA files. Returns the old certificate, if it could be
    /// read, so that it can be removed from certificate stores too.
    pub fn destroy(files: &CaFiles) -> Result<Option<CaCert>> {
        let old = CaCert::from_file(&files.cert()).ok();
        // Certificate first: a crash then leaves an incomplete CA, never
        // a certificate without its key.
        for p in [files.cert(), files.key(), files.secret.clone()] {
            match fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io(p)(e)),
            }
        }
        Ok(old)
    }

    /// Replace the CA with a new one, with a new secret. Returns the new CA
    /// and the old certificate.
    pub fn replace(files: &CaFiles, label: &str) -> Result<(Self, Option<CaCert>)> {
        let old = Self::destroy(files)?;
        Ok((Self::create(files, label)?, old))
    }

    /// The public certificate.
    pub fn cert(&self) -> &CaCert {
        &self.cert
    }

    pub(crate) fn issuer(&self) -> &Issuer<'static, KeyPair> {
        &self.issuer
    }

    /// The key as encrypted PKCS#8 PEM.
    fn encrypted_key_pem(&self, secret: &str) -> Result<String> {
        let der = Zeroizing::new(self.issuer.key().serialize_der());
        let info = PrivateKeyInfoRef::from_der(&der).map_err(|e| Error::Key(e.to_string()))?;
        let enc = info
            .encrypt(secret.as_bytes())
            .map_err(|e| Error::Key(e.to_string()))?;
        Ok(enc
            .to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)
            .map_err(|e| Error::Key(e.to_string()))?
            .to_string())
    }
}

fn have(b: bool) -> &'static str {
    if b { "present" } else { "missing" }
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(i.as_bytes()), o);
        }
    }

    #[test]
    fn generated_ca_reads_back() {
        let ca = Authority::generate("test", OffsetDateTime::now_utc()).unwrap();
        let c = CaCert::from_pem(&ca.cert().pem()).unwrap();
        assert_eq!(&c, ca.cert());
        assert!(c.name().starts_with("FeroVault CA (test, "));
        assert_eq!(c.fingerprint().len(), 32 * 3 - 1);
        assert!(c.not_after() - c.not_before() > Duration::days(3650));
    }
}
