// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Connections to the real servers, with strict certificate checks.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls::crypto::CryptoProvider;

use crate::{Error, Upstream};

/// The TLS provider for all proxy connections: aws-lc-rs, the rustls
/// default, with post-quantum key exchange.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Client configuration for upstream connections. Certificates are always
/// checked; there is no option to turn that off.
pub fn client_config(up: &Upstream) -> Result<ClientConfig, Error> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(Error::Tls)?;
    // No ALPN here: the HTTP connector sets h2 and http/1.1 itself, and the
    // WebSocket connector needs plain HTTP/1.1.
    let cfg = match up {
        Upstream::Platform => {
            let v = rustls_platform_verifier::Verifier::new(provider()).map_err(Error::Tls)?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(v))
                .with_no_client_auth()
        }
        Upstream::Roots(roots) => {
            let mut store = rustls::RootCertStore::empty();
            for r in roots {
                store.add(r.clone()).map_err(Error::Tls)?;
            }
            builder.with_root_certificates(store).with_no_client_auth()
        }
    };
    Ok(cfg)
}
