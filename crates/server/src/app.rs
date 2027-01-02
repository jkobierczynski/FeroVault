// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The running server: store, CA, rules and the proxy, which can be
//! stopped and started again while the admin API stays up.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ferovault_api as api;
use ferovault_ca::{Authority, CaFiles, LeafCache, LeafOptions};
use ferovault_proxy::{Mode, ProxyConfig, RunningProxy};
use ferovault_rules::RuleSet;
use ferovault_store::Store;
use ferovault_urlnorm::Pattern;
use tokio::net::TcpListener;

use crate::config::Config;
use crate::{Error, Result};

/// The CA's name in certificate stores.
const CA_LABEL: &str = "FeroVault";
/// The admin CA's name.
const ADMIN_CA_LABEL: &str = "FeroVault admin";

/// The admin CA: `<data>/admin/ca/`, its secret `admin-ca.secret` next to
/// the interception CA's secret (outside the data folder).
pub fn admin_ca_files(config: &Config) -> CaFiles {
    let secret = config
        .ca_secret
        .parent()
        .map_or_else(|| "admin-ca.secret".into(), |d| d.join("admin-ca.secret"));
    CaFiles::new(config.data_dir.join("admin"), secret)
}

/// The server's state, shared by the API handlers.
pub struct Server {
    config: Config,
    store: Store,
    leaves: Arc<LeafCache>,
    /// The interception CA certificate, which the server's own fetches
    /// (marks) trust.
    ca_cert: rustls::pki_types::CertificateDer<'static>,
    proxy_config: ProxyConfig,
    proxy: tokio::sync::Mutex<Option<RunningProxy>>,
    mode: Mutex<Mode>,
    started: Instant,
    token: String,
    devices: crate::devices::Devices,
    admin_ca: Authority,
    /// The remote door's certificate and its SHA-256, when the door is on.
    remote_cert: Option<(Arc<ferovault_ca::admin::ServerCert>, [u8; 32])>,
}

impl Server {
    /// Open everything the server needs: the data folder, the store, the
    /// CA (created on first start), the rules and the admin token.
    pub fn open(config: Config) -> Result<Arc<Self>> {
        private_dir(&config.data_dir)?;
        let reserve = config.store.reserve().map_err(Error::Config)?;
        let opts = ferovault_store::StoreOptions {
            reserve,
            ..ferovault_store::StoreOptions::default()
        };
        let store = Store::open_with(config.data_dir.join("store"), opts).map_err(|e| match e {
            ferovault_store::Error::Locked(p) => Error::Locked(p),
            e => Error::Store(e),
        })?;
        let files = CaFiles::new(&config.data_dir, &config.ca_secret);
        let ca = match Authority::load(&files) {
            Err(ferovault_ca::Error::Missing(_)) => {
                tracing::info!(dir = %files.dir().display(), "creating the CA");
                Authority::create(&files, CA_LABEL)?
            }
            r => r?,
        };
        let ca_cert = ca.cert().der().clone();
        let leaves = Arc::new(LeafCache::new(Arc::new(ca), LeafOptions::default())?);
        let rules = match &config.rules {
            Some(p) if p.exists() => {
                RuleSet::load(p).map_err(|e| Error::Rules(format!("{}: {e}", p.display())))?
            }
            Some(p) => {
                tracing::warn!(file = %p.display(), "no rules file: nothing is archived");
                RuleSet::empty()
            }
            None => RuleSet::empty(),
        };
        let never_intercept = config
            .never_intercept
            .iter()
            .map(|s| Pattern::parse(s).map_err(|e| Error::Config(format!("{s:?}: {e}"))))
            .collect::<Result<Vec<_>>>()?;
        let mode = to_proxy(config.proxy.mode.into());
        let proxy_config = ProxyConfig {
            rules: Arc::new(rules),
            never_intercept,
            mode,
            ..ProxyConfig::default()
        };
        let token = crate::token::ensure(&config.data_dir.join(api::TOKEN_FILE))?;
        let devices = crate::devices::Devices::open(&config.data_dir)?;
        let admin_files = admin_ca_files(&config);
        let admin_ca = match Authority::load(&admin_files) {
            Err(ferovault_ca::Error::Missing(_)) => {
                tracing::info!(dir = %admin_files.dir().display(), "creating the admin CA");
                Authority::create(&admin_files, ADMIN_CA_LABEL)?
            }
            r => r?,
        };
        let remote_cert = match config.api.remote {
            Some(addr) => {
                let mut names = vec![addr.ip().to_string()];
                if addr.ip().is_loopback() {
                    names.push("localhost".into());
                }
                names.extend(config.api.names.iter().cloned());
                let c = admin_ca.server_cert(
                    &names,
                    time::OffsetDateTime::now_utc(),
                    time::Duration::days(397),
                )?;
                let fp = ferovault_pairing::sha256(&c.chain[0]);
                Some((Arc::new(c), fp))
            }
            None => None,
        };
        Ok(Arc::new(Self {
            config,
            store,
            leaves,
            ca_cert,
            proxy_config,
            proxy: tokio::sync::Mutex::new(None),
            mode: Mutex::new(mode),
            started: Instant::now(),
            token,
            devices,
            admin_ca,
            remote_cert,
        }))
    }

    /// Paired devices, the pairing code and the audit log.
    pub fn devices(&self) -> &crate::devices::Devices {
        &self.devices
    }

    /// The admin CA, which signs device certificates and the remote door's
    /// certificate.
    pub fn admin_ca(&self) -> &Authority {
        &self.admin_ca
    }

    /// The remote door's certificate and its SHA-256, when the door is on.
    pub fn remote_cert(&self) -> Option<&(Arc<ferovault_ca::admin::ServerCert>, [u8; 32])> {
        self.remote_cert.as_ref()
    }

    /// The config the server runs with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The store.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The local admin token.
    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    /// Seconds since the server opened.
    pub fn uptime_s(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Start the proxy, unless it runs.
    pub async fn start_proxy(&self) -> Result<api::ProxyStatus> {
        let mut p = self.proxy.lock().await;
        if p.is_none() {
            let addr = self.config.proxy.listen;
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|e| Error::Bind(addr.to_string(), e))?;
            let mut cfg = self.proxy_config.clone();
            cfg.mode = self.mode();
            let running =
                RunningProxy::start(cfg, self.leaves.clone(), self.store.clone(), listener)
                    .await
                    .map_err(|e| Error::Proxy(e.to_string()))?;
            tracing::info!(addr = %running.addr(), "proxy started");
            *p = Some(running);
        }
        Ok(self.status_of(p.as_ref()))
    }

    /// Stop the proxy, if it runs. Captures still being recorded are
    /// written first.
    pub async fn stop_proxy(&self) -> api::ProxyStatus {
        let mut p = self.proxy.lock().await;
        if let Some(running) = p.take() {
            running.shutdown().await;
            tracing::info!("proxy stopped");
        }
        self.status_of(None)
    }

    /// Whether the proxy runs, and where.
    pub async fn proxy_status(&self) -> api::ProxyStatus {
        let p = self.proxy.lock().await;
        self.status_of(p.as_ref())
    }

    fn status_of(&self, p: Option<&RunningProxy>) -> api::ProxyStatus {
        api::ProxyStatus {
            running: p.is_some(),
            listen: p
                .map_or(self.config.proxy.listen, RunningProxy::addr)
                .to_string(),
            mode: from_proxy(self.mode()),
            captures_written: p.map_or(0, RunningProxy::captures_written),
            not_recorded_reserve: p.map_or(0, RunningProxy::not_recorded_reserve),
        }
    }

    /// What the server's own fetches need to go through the running
    /// proxy: its address, the interception CA and the crawler token.
    /// None while the proxy is stopped.
    pub async fn fetch_config(&self) -> Option<ferovault_crawler::FetchConfig> {
        let p = self.proxy.lock().await;
        p.as_ref().map(|r| {
            ferovault_crawler::FetchConfig::new(r.addr(), self.ca_cert.clone(), r.crawler_token())
        })
    }

    /// Write the proxy's open capture of `url` now; its id.
    pub async fn write_page(&self, url: &str) -> Option<ferovault_store::CaptureId> {
        let p = self.proxy.lock().await;
        p.as_ref()?
            .write_page(url, std::time::Duration::from_secs(15))
            .await
    }

    /// The current mode.
    pub fn mode(&self) -> Mode {
        *self.mode.lock().expect("mode lock")
    }

    /// Change the mode; a running proxy switches at once. It lasts until
    /// the server stops; the config's mode applies at the next start.
    pub async fn set_mode(&self, mode: api::Mode) -> api::Mode {
        let m = to_proxy(mode);
        let p = self.proxy.lock().await;
        *self.mode.lock().expect("mode lock") = m;
        if let Some(running) = p.as_ref() {
            running.set_mode(m);
        }
        tracing::info!(mode = ?mode, "mode changed");
        mode
    }
}

/// API mode to proxy mode.
pub fn to_proxy(m: api::Mode) -> Mode {
    match m {
        api::Mode::Live => Mode::Live,
        api::Mode::LiveWithFallback => Mode::LiveWithFallback,
        api::Mode::ArchiveFirst => Mode::ArchiveFirst,
        api::Mode::Offline => Mode::Offline,
        api::Mode::TimeTravel { as_of } => Mode::TimeTravel(as_of),
    }
}

/// Proxy mode to API mode.
pub fn from_proxy(m: Mode) -> api::Mode {
    match m {
        Mode::Live => api::Mode::Live,
        Mode::LiveWithFallback => api::Mode::LiveWithFallback,
        Mode::ArchiveFirst => api::Mode::ArchiveFirst,
        Mode::Offline => api::Mode::Offline,
        Mode::TimeTravel(as_of) => api::Mode::TimeTravel { as_of },
    }
}

/// Create a directory (and its parents) that only the owner can open.
pub(crate) fn private_dir(dir: &Path) -> Result<()> {
    let io = |e| Error::Io(dir.to_path_buf(), e);
    fs::create_dir_all(dir).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io)?;
    }
    Ok(())
}
