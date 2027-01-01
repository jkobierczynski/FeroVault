// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Install and control the server as a service: systemd on Linux, launchd
//! on macOS, the service manager on Windows.
//!
//! `install` writes a default config if there is none, checks it, registers
//! the service to start at boot (or at login, for the user scope) and
//! starts it. The service runs `ferovault-server run --config <file>`
//! (`service-run` on Windows, which talks to the service manager).

pub mod launchd;
pub mod systemd;
#[cfg(windows)]
pub mod windows;

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{Config, Places, Scope};
use crate::{Error, Result};

/// The service's name (systemd unit, Windows service).
pub const NAME: &str = "ferovault";
/// The launchd label.
pub const LABEL: &str = "org.ferovault.server";
/// The Windows service name.
pub const WINDOWS_NAME: &str = "FeroVault";

/// What to install.
#[derive(Clone, Debug)]
pub struct Install {
    /// System service or user service.
    pub scope: Scope,
    /// The config file the service runs with (made if missing).
    pub config: PathBuf,
    /// The server program.
    pub exe: PathBuf,
}

impl Install {
    /// The default config for the scope, and this program.
    pub fn new(scope: Scope, config: Option<PathBuf>) -> Result<Self> {
        let config = match config {
            Some(c) => c,
            None => places(scope)?.config,
        };
        let exe = std::env::current_exe()
            .and_then(|p| p.canonicalize())
            .map_err(|e| Error::Service(format!("cannot find this program: {e}")))?;
        Ok(Self {
            scope,
            config: absolute(&config)?,
            exe: plain(exe),
        })
    }
}

/// The default places for a scope.
pub fn places(scope: Scope) -> Result<Places> {
    Places::default_for(scope).ok_or_else(|| Error::Service("the home folder is unknown".into()))
}

/// Install and start the service. Returns the config it runs with.
pub fn install(i: &Install) -> Result<Config> {
    let config = ensure_config(i)?;
    if cfg!(target_os = "linux") {
        systemd::install(i, &config)?;
    } else if cfg!(target_os = "macos") {
        launchd::install(i, &config)?;
    } else {
        #[cfg(windows)]
        windows::install(i, &config)?;
        #[cfg(not(windows))]
        return Err(unsupported());
    }
    Ok(config)
}

/// Stop and remove the service. The config and the data stay.
pub fn uninstall(scope: Scope) -> Result<()> {
    if cfg!(target_os = "linux") {
        systemd::uninstall(scope)
    } else if cfg!(target_os = "macos") {
        launchd::uninstall(scope)
    } else {
        #[cfg(windows)]
        return windows::uninstall(scope);
        #[cfg(not(windows))]
        Err(unsupported())
    }
}

/// Start the installed service.
pub fn start(scope: Scope) -> Result<()> {
    if cfg!(target_os = "linux") {
        systemd::control(scope, "start")
    } else if cfg!(target_os = "macos") {
        launchd::start(scope)
    } else {
        #[cfg(windows)]
        return windows::start(scope);
        #[cfg(not(windows))]
        Err(unsupported())
    }
}

/// Stop the service (it starts again at the next boot).
pub fn stop(scope: Scope) -> Result<()> {
    if cfg!(target_os = "linux") {
        systemd::control(scope, "stop")
    } else if cfg!(target_os = "macos") {
        launchd::stop(scope)
    } else {
        #[cfg(windows)]
        return windows::stop(scope);
        #[cfg(not(windows))]
        Err(unsupported())
    }
}

/// `running`, `stopped` or `not installed`.
pub fn status(scope: Scope) -> Result<&'static str> {
    if cfg!(target_os = "linux") {
        systemd::status(scope)
    } else if cfg!(target_os = "macos") {
        launchd::status(scope)
    } else {
        #[cfg(windows)]
        return windows::status(scope);
        #[cfg(not(windows))]
        Err(unsupported())
    }
}

#[allow(dead_code)]
fn unsupported() -> Error {
    Error::Service("services are supported on Linux, macOS and Windows".into())
}

/// Read the config, or write the scope's default there first.
fn ensure_config(i: &Install) -> Result<Config> {
    if !i.config.exists() {
        let c = places(i.scope)?.config();
        if let Some(d) = i.config.parent() {
            std::fs::create_dir_all(d).map_err(|e| Error::Io(d.to_path_buf(), e))?;
        }
        std::fs::write(&i.config, c.to_toml()).map_err(|e| Error::Io(i.config.clone(), e))?;
        println!("wrote a default config to {}", i.config.display());
    }
    Config::load(&i.config).map_err(Error::Config)
}

fn absolute(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .map_err(|e| Error::Service(e.to_string()))?
            .join(p))
    }
}

/// Without the `\\?\` prefix Windows' canonicalize adds.
fn plain(p: PathBuf) -> PathBuf {
    match p.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(s) => PathBuf::from(s),
        None => p,
    }
}

/// Run a command; fail with its output.
pub(crate) fn sh(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .output()
        .map_err(|e| Error::Service(format!("{cmd:?}: {e}")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(Error::Service(format!(
            "{cmd:?} failed ({}): {}{}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        )))
    }
}
