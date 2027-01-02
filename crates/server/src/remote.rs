// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The remote door (step 1i): the admin API over HTTPS for paired devices.
//!
//! The certificate comes from the admin CA and is made new at every start
//! (the key lives in memory only). A client certificate is asked for but
//! not required: a device that has not paired yet, or the browser
//! extension with its token, comes without one. A certificate it shows
//! must be signed by the admin CA; whether its device is still paired and
//! not revoked is checked on every request ([`crate::http`]), so revoking
//! also ends a connection already open.

use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::app::Server;
use crate::http::{Door, Peer};
use crate::{Error, Result};

/// The TLS setup of the remote door.
pub fn tls_config(server: &Server) -> Result<rustls::ServerConfig> {
    let (cert, _) = server
        .remote_cert()
        .ok_or_else(|| Error::Config("the remote door is off".into()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(server.admin_ca().cert().der().clone())
        .map_err(|e| Error::Config(format!("admin CA: {e}")))?;
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| Error::Config(format!("client verifier: {e}")))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Config(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert.chain.clone(), cert.key.clone_key())
        .map_err(|e| Error::Config(format!("remote door certificate: {e}")))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Serve the remote door on `listener` until `stop` turns true.
pub async fn serve(
    server: Arc<Server>,
    listener: TcpListener,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(tls_config(&server)?));
    let app = crate::http::router(server, Door::Remote);
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            r = listener.accept() => {
                let Ok((tcp, _)) = r else { continue };
                let (acceptor, app) = (acceptor.clone(), app.clone());
                conns.spawn(async move {
                    let tls = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                        Ok(Ok(t)) => t,
                        _ => return,
                    };
                    let peer = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(|c| ferovault_pairing::sha256(c));
                    let svc = TowerToHyperService::new(app.layer(Extension(Peer(peer))));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
            _ = stop.wait_for(|v| *v) => break,
        }
        while conns.try_join_next().is_some() {}
    }
    conns.shutdown().await;
    Ok(())
}
