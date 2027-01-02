// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Starting and stopping the proxy.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use ferovault_ca::LeafCache;
use ferovault_store::Store;
use hudsucker::Proxy;
use hudsucker::certificate_authority::CertificateAuthority;
use hudsucker::hyper::Uri;
use hudsucker::hyper::http::uri::Authority;
use hudsucker::rustls::ServerConfig;
use hudsucker::tokio_tungstenite::Connector;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::handler::{Counters, Handler, Shared};
use crate::index::ReplayIndex;
use crate::recorder::{OnWritten, Recorder};
use crate::upstream::{client_config, provider};
use crate::{Error, Mode, ProxyConfig};

/// Counts every upstream connection the HTTP client opens.
#[derive(Clone)]
struct Counting<C> {
    inner: C,
    n: Arc<AtomicU64>,
}

impl<C: tower_service::Service<Uri>> tower_service::Service<Uri> for Counting<C> {
    type Response = C::Response;
    type Error = C::Error;
    type Future = C::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        self.n.fetch_add(1, Ordering::Relaxed);
        self.inner.call(uri)
    }
}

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

/// How requests were answered so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayStats {
    /// Answered by the exact tier.
    pub exact: u64,
    /// Answered by the normalised tier.
    pub normalised: u64,
    /// Answered by a per-site rule.
    pub site: u64,
    /// Answered with a recorded variant of an image.
    pub image_variant: u64,
    /// Empty answers (preflights, POST, beacons, trackers).
    pub empty: u64,
    /// Not in the archive.
    pub miss: u64,
    /// Refused offline: tunnels, WebSockets, other protocols.
    pub refused: u64,
    /// Attempts to reach a real server.
    pub upstream: u64,
}

/// A running proxy.
pub struct RunningProxy {
    addr: SocketAddr,
    recorder: Arc<Recorder>,
    shared: Arc<Shared>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    ticker: JoinHandle<()>,
}

impl RunningProxy {
    /// Start a proxy on `listener`, issuing leaves from `leaves`, recording
    /// into and replaying from `store`. The replay index is built from the
    /// store first, which reads every manifest.
    pub async fn start(
        config: ProxyConfig,
        leaves: Arc<LeafCache>,
        store: Store,
        listener: TcpListener,
    ) -> Result<Self, Error> {
        let addr = listener.local_addr().map_err(Error::Io)?;
        let tls = client_config(&config.upstream)?;
        let upstream = Arc::new(AtomicU64::new(0));
        let https = Counting {
            inner: hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls.clone())
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .build(),
            n: upstream.clone(),
        };
        let index = {
            let (s, c) = (store.clone(), config.clone());
            Arc::new(
                tokio::task::spawn_blocking(move || ReplayIndex::load(&s, &c))
                    .await
                    .map_err(|e| Error::Index(e.to_string()))?
                    .map_err(|e| Error::Index(e.to_string()))?,
            )
        };
        let hook: OnWritten = {
            let (index, cfg) = (index.clone(), config.clone());
            Arc::new(move |store: &Store, id| {
                if let Err(e) = index.add(store, &cfg, id) {
                    tracing::error!(capture = id, error = %e, "capture not added to the replay index");
                }
            })
        };
        let recorder = Recorder::new(
            store.clone(),
            config.rules.clone(),
            config.page_idle,
            Some(hook),
        );
        let idle = config.page_idle;
        let mode = config.mode;
        let shared = Arc::new(Shared {
            config,
            recorder: recorder.clone(),
            store,
            index,
            mode: RwLock::new(mode),
            counters: Counters {
                upstream,
                ..Default::default()
            },
            misses: Default::default(),
            crawler_token: new_token(),
        });
        let (stop, stopped) = oneshot::channel::<()>();
        let proxy = Proxy::builder()
            .with_listener(listener)
            .with_ca(Ca(leaves))
            .with_http_connector(https)
            .with_http_handler(Handler::new(shared.clone()))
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
            shared,
            stop: Some(stop),
            task,
            ticker,
        })
    }

    /// The address the proxy listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The current mode.
    pub fn mode(&self) -> Mode {
        self.shared.mode()
    }

    /// Change the mode for all new requests.
    pub fn set_mode(&self, mode: Mode) {
        *self.shared.mode.write().unwrap_or_else(|e| e.into_inner()) = mode;
    }

    /// Replayable exchanges in the index.
    pub fn archived_exchanges(&self) -> usize {
        self.shared.index.len()
    }

    /// How requests were answered so far.
    pub fn stats(&self) -> ReplayStats {
        let c = &self.shared.counters;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        ReplayStats {
            exact: g(&c.exact),
            normalised: g(&c.normalised),
            site: g(&c.site),
            image_variant: g(&c.image_variant),
            empty: g(&c.empty),
            miss: g(&c.miss),
            refused: g(&c.refused),
            upstream: g(&c.upstream),
        }
    }

    /// The last URLs not found in the archive (up to 100), oldest first.
    pub fn recent_misses(&self) -> Vec<String> {
        let m = self.shared.misses.lock().unwrap_or_else(|e| e.into_inner());
        m.iter().cloned().collect()
    }

    /// Captures written so far.
    pub fn captures_written(&self) -> u64 {
        self.recorder.written()
    }

    /// The token the crawler sends in `x-ferovault-crawler`. A new one is
    /// made at every start.
    pub fn crawler_token(&self) -> &str {
        &self.shared.crawler_token
    }

    /// Requests passed on without recording since the start, because the
    /// store's free-space reserve stopped recording.
    pub fn not_recorded_reserve(&self) -> u64 {
        self.shared
            .counters
            .reserve
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Pages not written because their rule's criteria do not keep them.
    pub fn captures_rejected(&self) -> u64 {
        self.recorder.rejected()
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

    /// Wait up to `wait` for exchanges still streaming, then write the open
    /// capture of the page at `url` now, leaving other pages open. Its id,
    /// if one was open and written.
    pub async fn write_page(
        &self,
        url: &str,
        wait: Duration,
    ) -> Option<ferovault_store::CaptureId> {
        let u = ferovault_urlnorm::canonical(url).ok()?;
        self.recorder.write_page(u.as_str(), wait).await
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

/// 128 random bits as hex.
fn new_token() -> String {
    use aws_lc_rs::rand::SecureRandom;
    let mut b = [0u8; 16];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("system random");
    b.iter().map(|x| format!("{x:02x}")).collect()
}
