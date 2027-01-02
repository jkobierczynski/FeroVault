// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! A paired device's profile: which server, which device, the admin CA to
//! trust, and the device's certificate and key.
//!
//! On disk it is a folder ([`Profile::default_dir`], or any other):
//!
//! - `profile.json`: the server address and the device;
//! - `ca.pem`: the server's admin CA (public);
//! - `device.pem`: this device's certificate (public);
//! - `device.key`: this device's key, PKCS#8 DER. Mode 0600 on Unix; on
//!   Windows it inherits the folder's permissions (the user's profile).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ferovault_api as api;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// A paired device's profile.
pub struct Profile {
    /// The remote door, `host:port`.
    pub server: String,
    /// This device, as the server paired it.
    pub device: api::Device,
    /// The admin CA certificate (PEM).
    pub ca_pem: String,
    /// This device's certificate (PEM).
    pub cert_pem: String,
    /// This device's key.
    key: PrivatePkcs8KeyDer<'static>,
}

impl Clone for Profile {
    fn clone(&self) -> Self {
        Self {
            server: self.server.clone(),
            device: self.device.clone(),
            ca_pem: self.ca_pem.clone(),
            cert_pem: self.cert_pem.clone(),
            key: self.key.clone_key(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Meta {
    server: String,
    device: api::Device,
}

fn io(p: &Path) -> impl Fn(std::io::Error) -> Error + '_ {
    move |e| Error::Io(format!("{}: {e}", p.display()))
}

impl Profile {
    pub(crate) fn new(
        server: String,
        device: api::Device,
        ca_pem: String,
        cert_pem: String,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self> {
        let PrivateKeyDer::Pkcs8(key) = key else {
            return Err(Error::Pairing("the device key is not PKCS#8".into()));
        };
        Ok(Self {
            server,
            device,
            ca_pem,
            cert_pem,
            key,
        })
    }

    /// The default profile folder: `$XDG_CONFIG_HOME/ferovault/device`
    /// (`~/.config/...`), `%APPDATA%\FeroVault\device` on Windows,
    /// `~/Library/Application Support/FeroVault/device` on macOS.
    /// `FEROVAULT_PROFILE` overrides it.
    pub fn default_dir() -> Option<PathBuf> {
        let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
        if let Some(p) = env("FEROVAULT_PROFILE") {
            return Some(p);
        }
        if cfg!(windows) {
            Some(env("APPDATA")?.join("FeroVault").join("device"))
        } else if cfg!(target_os = "macos") {
            Some(env("HOME")?.join("Library/Application Support/FeroVault/device"))
        } else {
            let base = env("XDG_CONFIG_HOME").or_else(|| Some(env("HOME")?.join(".config")))?;
            Some(base.join("ferovault").join("device"))
        }
    }

    /// Write the profile to `dir`, which must not hold one yet.
    pub fn save(&self, dir: &Path) -> Result<()> {
        if dir.join("profile.json").exists() {
            return Err(Error::Io(format!(
                "{} already holds a profile; remove it first",
                dir.display()
            )));
        }
        fs::create_dir_all(dir).map_err(io(dir))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io(dir))?;
        }
        let write = |name: &str, data: &[u8], private: bool| -> Result<()> {
            let p = dir.join(name);
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            if private {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let _ = private;
            let mut f = o.open(&p).map_err(io(&p))?;
            f.write_all(data).map_err(io(&p))?;
            f.sync_all().map_err(io(&p))
        };
        // The key first and the profile last, so a half-written folder is
        // never taken for a profile.
        write("device.key", self.key.secret_pkcs8_der(), true)?;
        write("device.pem", self.cert_pem.as_bytes(), false)?;
        write("ca.pem", self.ca_pem.as_bytes(), false)?;
        let meta = Meta {
            server: self.server.clone(),
            device: self.device.clone(),
        };
        let json = serde_json::to_vec_pretty(&meta).expect("a profile serialises");
        write("profile.json", &json, false)
    }

    /// Read the profile in `dir`.
    pub fn load(dir: &Path) -> Result<Self> {
        let read = |name: &str| {
            let p = dir.join(name);
            fs::read(&p).map_err(io(&p))
        };
        let meta: Meta = serde_json::from_slice(&read("profile.json")?)
            .map_err(|e| Error::Io(format!("{}: {e}", dir.join("profile.json").display())))?;
        let text = |b: Vec<u8>, name: &str| {
            String::from_utf8(b).map_err(|_| Error::Io(format!("{name} is not text")))
        };
        let p = Self {
            server: meta.server,
            device: meta.device,
            ca_pem: text(read("ca.pem")?, "ca.pem")?,
            cert_pem: text(read("device.pem")?, "device.pem")?,
            key: PrivatePkcs8KeyDer::from(read("device.key")?),
        };
        p.tls_config()?;
        Ok(p)
    }

    /// TLS for the remote door: trust only the admin CA; show the device
    /// certificate.
    pub(crate) fn tls_config(&self) -> Result<rustls::ClientConfig> {
        let bad = |what: &str, e: String| Error::Io(format!("the profile's {what}: {e}"));
        let ca = CertificateDer::from_pem_slice(self.ca_pem.as_bytes())
            .map_err(|e| bad("CA", e.to_string()))?;
        let cert = CertificateDer::from_pem_slice(self.cert_pem.as_bytes())
            .map_err(|e| bad("certificate", e.to_string()))?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca).map_err(|e| bad("CA", e.to_string()))?;
        rustls::ClientConfig::builder_with_provider(crate::wire::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| bad("TLS", e.to_string()))?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert], PrivateKeyDer::Pkcs8(self.key.clone_key()))
            .map_err(|e| bad("key", e.to_string()))
    }
}
