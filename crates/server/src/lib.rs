// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The FeroVault server: proxy, admin API and scheduler, run as a service.
//!
//! [`run`] opens the store, the CA and the rules, starts the proxy (unless
//! the config says not to) and serves the admin API until told to stop.
//! The proxy can be stopped and started again through the API while the
//! API stays up. [`service`] installs the server as a systemd, launchd or
//! Windows service.

pub mod app;
pub mod config;
pub mod devices;
pub mod http;
pub mod remote;
pub mod service;
pub mod token;

use std::future::Future;
use std::path::PathBuf;

use tokio::net::TcpListener;

pub use app::Server;
pub use config::{Config, Places, Scope};

/// Why the server could not start or stop.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A bad config.
    #[error("config: {0}")]
    Config(String),
    /// A file or folder.
    #[error("{path}: {source}", path = .0.display(), source = .1)]
    Io(PathBuf, #[source] std::io::Error),
    /// Another server (or a local command) holds the store.
    #[error("the store {} is in use by another process", .0.display())]
    Locked(PathBuf),
    /// The store.
    #[error("store: {0}")]
    Store(#[from] ferovault_store::Error),
    /// The CA.
    #[error("CA: {0}")]
    Ca(#[from] ferovault_ca::Error),
    /// The rules file.
    #[error("rules: {0}")]
    Rules(String),
    /// An address could not be bound.
    #[error("cannot listen on {0}: {1}")]
    Bind(String, #[source] std::io::Error),
    /// The proxy.
    #[error("proxy: {0}")]
    Proxy(String),
    /// Installing or controlling the service.
    #[error("service: {0}")]
    Service(String),
}

/// A result with [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Run the server until `shutdown` completes, then stop the API and the
/// proxy (captures being recorded are written first).
///
/// The API address is bound before the proxy starts. If the proxy cannot
/// start (its port is taken), the server logs it and keeps the API up, so
/// the proxy can be started later through the API.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let api_addr = config.api.listen;
    let start = config.proxy.start;
    let server = tokio::task::spawn_blocking(move || Server::open(config))
        .await
        .map_err(|e| Error::Service(e.to_string()))??;
    let listener = TcpListener::bind(api_addr)
        .await
        .map_err(|e| Error::Bind(api_addr.to_string(), e))?;
    if start && let Err(e) = server.start_proxy().await {
        tracing::error!(error = %e, "the proxy did not start; start it through the API");
    }
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop_tx.send(true);
    });
    let remote = match server.config().api.remote {
        Some(addr) => {
            let l = TcpListener::bind(addr)
                .await
                .map_err(|e| Error::Bind(addr.to_string(), e))?;
            tracing::info!(addr = %addr, "remote door listening (HTTPS, paired devices)");
            Some(tokio::spawn(remote::serve(server.clone(), l, stop.clone())))
        }
        None => None,
    };
    let watch = tokio::spawn(watch_space(server.clone()));
    tracing::info!(addr = %api_addr, "admin API listening");
    let mut local_stop = stop.clone();
    axum::serve(listener, http::router(server.clone(), http::Door::Local))
        .with_graceful_shutdown(async move {
            let _ = local_stop.wait_for(|v| *v).await;
        })
        .await
        .map_err(|e| Error::Io(PathBuf::from("admin API"), e))?;
    if let Some(r) = remote {
        match r.await {
            Ok(Err(e)) => tracing::error!(error = %e, "the remote door failed"),
            Err(e) => tracing::error!(error = %e, "the remote door failed"),
            Ok(Ok(())) => {}
        }
    }
    watch.abort();
    server.stop_proxy().await;
    tracing::info!("server stopped");
    Ok(())
}

/// Look at the free space every few seconds and say in the log when the
/// reserve stops recording and when recording starts again. (Alerts to the
/// rule file's sinks come with step 2h2.)
async fn watch_space(server: std::sync::Arc<Server>) {
    let mut was = true;
    loop {
        let s = server.clone();
        let r = tokio::task::spawn_blocking(move || s.store().space()).await;
        match r {
            Ok(Ok(sp)) if sp.recording != was => {
                was = sp.recording;
                if was {
                    tracing::info!(
                        free = sp.free,
                        reserve = sp.reserve,
                        "recording starts again: the volume has room"
                    );
                } else {
                    tracing::error!(
                        free = sp.free,
                        reserve = sp.reserve,
                        "recording stopped: the volume is down to its free-space reserve; \
                         pages still load but are not kept. Free space, or lower [store] reserve"
                    );
                }
            }
            Ok(Err(e)) => tracing::warn!(error = %e, "cannot read the free space"),
            _ => {}
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

/// Completes on Ctrl-C, or on SIGTERM on Unix. The handlers are set up
/// when this is called (inside a runtime), so a signal that arrives while
/// the server is still starting is not lost.
pub fn signal() -> impl Future<Output = ()> + Send + 'static {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
        async move {
            tokio::select! {
                _ = int.recv() => {}
                _ = term.recv() => {}
            }
        }
    }
    #[cfg(not(unix))]
    {
        async {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Send the log to standard error, or append it to `file`.
pub fn init_log(file: Option<&std::path::Path>) -> Result<()> {
    let b = tracing_subscriber::fmt().with_max_level(tracing::Level::INFO);
    match file {
        Some(p) => {
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d).map_err(|e| Error::Io(d.to_path_buf(), e))?;
            }
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .map_err(|e| Error::Io(p.to_path_buf(), e))?;
            let _ = b
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(f))
                .try_init();
        }
        None => {
            let _ = b.with_writer(std::io::stderr).try_init();
        }
    }
    Ok(())
}
