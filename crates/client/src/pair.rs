// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Pairing this device with a server's remote door (see
//! `ferovault_pairing` for the protocol).

use std::sync::{Arc, Mutex};

use ferovault_api as api;
use ferovault_pairing as pairing;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::wire::{connect, exchange, provider, server_name};
use crate::{Error, Profile, Result};

/// Before pairing the device trusts no certificate: it takes any, and
/// keeps it. The pairing then proves it was the server's own.
#[derive(Debug)]
struct Seen(Mutex<Option<Vec<u8>>>, Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match s.as_deref() {
            // Every connection of one pairing must see the same certificate.
            Some(old) if old != end.as_ref() => Err(rustls::Error::General(
                "the server's certificate changed during pairing".into(),
            )),
            _ => {
                *s = Some(end.to_vec());
                Ok(ServerCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.1.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.1.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.1.signature_verification_algorithms.supported_schemes()
    }
}

fn post(seen: &Arc<Seen>, server: &str, path: &str, body: &[u8]) -> Result<Vec<u8>> {
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Io(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(seen.clone())
        .with_no_client_auth();
    let tcp = connect(server)?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), server_name(server)?)
        .map_err(|e| Error::Io(format!("{server}: {e}")))?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let r = exchange(
        &mut s,
        server,
        "POST",
        &format!("{}{path}", api::PREFIX),
        &[],
        body,
    )?;
    if r.status != 200 {
        let message = serde_json::from_slice::<api::ApiError>(&r.body)
            .map(|e| e.error)
            .unwrap_or_else(|_| String::from_utf8_lossy(&r.body).into_owned());
        return Err(Error::Api {
            status: r.status,
            message,
        });
    }
    Ok(r.body)
}

/// Pair this device with the remote door at `server` (`host:port`) using
/// the one-time `code` an administrator was shown. On success the server
/// has proved it knows the code and that its certificate is the one this
/// device saw; the profile trusts its admin CA from now on. Save it with
/// [`Profile::save`].
pub fn pair(server: &str, code: &str) -> Result<Profile> {
    crate::trace("POST", "/pair/start");
    let seen = Arc::new(Seen(Mutex::new(None), provider()));
    let (dev, msg) = pairing::Device::start(code).map_err(|e| Error::Pairing(e.to_string()))?;
    let start = serde_json::to_vec(&api::PairStart {
        msg: pairing::hex(&msg),
    })
    .expect("serialises");
    let b = post(&seen, server, "/pair/start", &start)?;
    let started: api::PairStarted =
        serde_json::from_slice(&b).map_err(|e| Error::Answer(e.to_string()))?;
    let server_msg = pairing::unhex(&started.msg)
        .ok_or_else(|| Error::Answer("the server's message is not hex".into()))?;
    let key = dev
        .finish(&server_msg)
        .map_err(|e| Error::Pairing(e.to_string()))?;
    let cert = seen
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| Error::Pairing("no server certificate seen".into()))?;
    let fp = pairing::sha256(&cert);
    let (device_key, csr) =
        ferovault_ca::admin::device_request().map_err(|e| Error::Pairing(e.to_string()))?;
    let confirm = key.device_confirm(
        &fp,
        &api::PairFinish::confirmed(&started.session, Some(&csr)),
    );
    let finish = serde_json::to_vec(&api::PairFinish {
        session: started.session,
        csr: Some(csr),
        confirm: pairing::hex(&confirm),
    })
    .expect("serialises");
    crate::trace("POST", "/pair/finish");
    let b = post(&seen, server, "/pair/finish", &finish)?;
    let p: api::Paired = serde_json::from_slice(&b).map_err(|e| Error::Answer(e.to_string()))?;
    let their = pairing::unhex(&p.confirm)
        .ok_or_else(|| Error::Answer("the server's confirmation is not hex".into()))?;
    key.check_server(&fp, &p.confirmed(), &their).map_err(|_| {
        Error::Pairing("the server could not prove it knows the code; nothing was saved".into())
    })?;
    let certificate = p
        .certificate
        .ok_or_else(|| Error::Answer("no device certificate".into()))?;
    let profile = Profile::new(server.to_string(), p.device, p.ca, certificate, device_key)?;
    // The server certificate seen must be the admin CA's.
    let mut roots = rustls::RootCertStore::empty();
    let ca = {
        use rustls::pki_types::pem::PemObject;
        CertificateDer::from_pem_slice(profile.ca_pem.as_bytes())
            .map_err(|e| Error::Answer(format!("the admin CA: {e}")))?
    };
    roots
        .add(ca)
        .map_err(|e| Error::Answer(format!("the admin CA: {e}")))?;
    rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|e| Error::Answer(e.to_string()))?
        .verify_server_cert(
            &CertificateDer::from(cert),
            &[],
            &server_name(server)?,
            &[],
            UnixTime::now(),
        )
        .map_err(|e| Error::Pairing(format!("the server certificate: {e}")))?;
    Ok(profile)
}
