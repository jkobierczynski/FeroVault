// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Certificates of the admin CA (step 1i): a second [`Authority`], apart
//! from the interception CA, that signs the admin API's TLS certificate
//! and the client certificates of paired devices. A browser never trusts
//! it, and it never signs a certificate for a web site.

use std::net::IpAddr;

use rcgen::{
    CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
    SerialNumber,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

use crate::{Authority, Error, Result, random};

/// How long a device certificate is valid (never past the CA). A lost
/// device is revoked; it does not wait for its certificate to end.
pub const DEVICE_VALIDITY: Duration = Duration::days(3650);

/// A TLS certificate with its key.
pub struct ServerCert {
    /// The certificate, then the CA.
    pub chain: Vec<CertificateDer<'static>>,
    /// The key.
    pub key: PrivateKeyDer<'static>,
}

impl std::fmt::Debug for ServerCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerCert").finish_non_exhaustive()
    }
}

fn serial() -> SerialNumber {
    let mut s = random(16);
    s[0] &= 0x7f;
    SerialNumber::from_slice(&s)
}

impl Authority {
    /// A TLS server certificate for `names` (host names or IP addresses),
    /// valid for `validity` from `now`, with a new key.
    pub fn server_cert(
        &self,
        names: &[String],
        now: OffsetDateTime,
        validity: Duration,
    ) -> Result<ServerCert> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "FeroVault admin API");
        params.distinguished_name = dn;
        params.subject_alt_names = names
            .iter()
            .map(|n| match n.trim_matches(['[', ']']).parse::<IpAddr>() {
                Ok(ip) => Ok(SanType::IpAddress(ip)),
                Err(_) => n
                    .as_str()
                    .try_into()
                    .map(SanType::DnsName)
                    .map_err(|_| Error::InvalidHost(n.clone())),
            })
            .collect::<Result<_>>()?;
        params.serial_number = Some(serial());
        params.not_before = now - Duration::hours(1);
        params.not_after = (now + validity).min(self.cert().not_after());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, self.issuer())?;
        Ok(ServerCert {
            chain: vec![cert.der().clone(), self.cert().der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        })
    }

    /// Sign a device's certificate request (PEM). Only the request's key
    /// is used; the name is `device` and the certificate allows client
    /// authentication only. Returns the certificate as DER and as PEM.
    pub fn sign_device(
        &self,
        csr_pem: &str,
        device: &str,
        now: OffsetDateTime,
    ) -> Result<(CertificateDer<'static>, String)> {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem)?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, device);
        dn.push(DnType::OrganizationName, "FeroVault device");
        params.distinguished_name = dn;
        params.serial_number = Some(serial());
        params.not_before = now - Duration::hours(1);
        params.not_after = (now + DEVICE_VALIDITY).min(self.cert().not_after());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        let req = CertificateSigningRequestParams {
            params,
            public_key: csr.public_key,
        };
        let c = req.signed_by(self.issuer())?;
        Ok((c.der().clone(), c.pem()))
    }
}

/// A new device key and a certificate request for it: the key (PKCS#8
/// DER, stays on the device) and the request (PEM, sent when pairing).
pub fn device_request() -> Result<(PrivateKeyDer<'static>, String)> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let params = CertificateParams::default();
    let csr = params.serialize_request(&key)?;
    Ok((
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        csr.pem()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_certificate_is_for_clients_and_names_the_device() {
        let now = OffsetDateTime::now_utc();
        let ca = Authority::generate("admin", now).unwrap();
        let (_key, csr) = device_request().unwrap();
        let (der, pem) = ca.sign_device(&csr, "dev-1", now).unwrap();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        let (_, c) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert!(c.subject().to_string().contains("dev-1"));
        let eku = c.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        assert!(ca.sign_device("not a request", "x", now).is_err());
        let s = ca
            .server_cert(
                &["127.0.0.1".into(), "vault.lan".into()],
                now,
                Duration::days(1),
            )
            .unwrap();
        let (_, c) = x509_parser::parse_x509_certificate(&s.chain[0]).unwrap();
        let san = c.subject_alternative_name().unwrap().unwrap().value;
        assert_eq!(san.general_names.len(), 2);
    }
}
