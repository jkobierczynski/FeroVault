// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Starting and stopping the proxy.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferovault_ca::LeafCache;
use ferovault_store::Store;
use hudsucker::Proxy;
use hudsucker::certificate_authority::CertificateAuthority;
use hudsucker::hyper::http::uri::Authority;
use hudsucker::rustls::ServerConfig;
use hudsucker::tokio_tungstenite::Connector;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::handler::{Handler, Shared};
use crate::recorder::Recorder;
use crate::upstream::{client_config, provider};
use crate::{Error, ProxyConfig};

/// Issues the certificates the browser sees, from the FeroVault CA.
struct Ca(Arc<LeafCache>);

impl CertificateAuthority for Ca {
    async fn gen_server_config(&self, authority: &Authority) -> Arc<ServerConfig> {
        let leaf = match self.0.get(authority.host()) {
            Ok(l) => l,
            Err(e) => {
                // The browser then sees a name mismatch, which is right
                // for a name no certificate can carry.
                tracing::warn!(host = authority.host(), error = %e, "no leaf certificate");
                self.0
                    .get("invalid.ferovault")
                    .expect("valid fallback name")
            }
        };
        let mut cfg = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("default protocol versions")
            .with_no_client_auth()
            .with_single_cert(leaf.chain.clone(), leaf.key())
            .expect("leaf matches its key");
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(cfg)
    }
}

/// A running proxy.
pub struct RunningProxy {
    addr: SocketAddr,
    recorder: Arc<Recorder>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    ticker: JoinHandle<()>,
}

impl RunningProxy {
    /// Start a proxy on `listener`, issuing leaves from `leaves` and
    /// recording into `store`.
    pub async fn start(
        config: ProxyConfig,
        leaves: Arc<LeafCache>,
        store: Store,
        listener: TcpListener,
    ) -> Result<Self, Error> {
        let addr = listener.local_addr().map_err(Error::Io)?;
        let tls = client_config(&config.upstream)?;
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls.clone())
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let recorder = Recorder::new(store, config.page_idle);
        let idle = config.page_idle;
        let shared = Arc::new(Shared {
            config,
            recorder: recorder.clone(),
        });
        let (stop, stopped) = oneshot::channel::<()>();
        let proxy = Proxy::builder()
            .with_listener(listener)
            .with_ca(Ca(leaves))
            .with_http_connector(https)
            .with_http_handler(Handler::new(shared))
            .with_websocket_connector(Connector::Rustls(Arc::new(tls)))
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .build()
            .map_err(Error::Proxy)?;
        let task = tokio::spawn(async move {
            if let Err(e) = proxy.start().await {
                tracing::error!(error = %e, "proxy stopped");
            }
        });
        let r = recorder.clone();
        let tick = (idle / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(tick).await;
                r.write_idle().await;
            }
        });
        Ok(Self {
            addr,
            recorder,
            stop: Some(stop),
            task,
            ticker,
        })
    }

    /// The address the proxy listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Captures written so far.
    pub fn captures_written(&self) -> u64 {
        self.recorder.written()
    }

    /// Captures that failed to write.
    pub fn write_errors(&self) -> u64 {
        self.recorder.errors()
    }

    /// Write every open page now, after waiting up to `wait` for exchanges
    /// still streaming.
    pub async fn flush(&self, wait: Duration) {
        self.recorder.flush(wait).await;
    }

    /// Stop accepting connections and write what was recorded.
    pub async fn shutdown(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut self.task).await;
        self.ticker.abort();
        self.recorder.flush(Duration::from_secs(5)).await;
    }
}
