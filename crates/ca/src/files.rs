// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Where the CA lives on disk, and careful file writes.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::io;
use crate::{Error, Result};

/// Locations of the CA files.
///
/// The certificate and the encrypted key are in `<data>/ca/`. The secret
/// that decrypts the key is a separate file that must be outside the data
/// folder, so that a copy of the data folder (a backup, an export) does not
/// carry a usable key.
///
/// On Unix the secret and the key are created with mode 0600 and the
/// secret's directory with 0700. On Windows they inherit the directory's
/// permissions, so the secret's directory must be readable only by the
/// service account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaFiles {
    /// The data folder.
    pub data: PathBuf,
    /// The secret file, outside `data`.
    pub secret: PathBuf,
}

impl CaFiles {
    /// CA files for a data folder and a secret file.
    pub fn new(data: impl Into<PathBuf>, secret: impl Into<PathBuf>) -> Self {
        Self {
            data: data.into(),
            secret: secret.into(),
        }
    }

    /// `<data>/ca`.
    pub fn dir(&self) -> PathBuf {
        self.data.join("ca")
    }

    /// The CA certificate, PEM. This file is public.
    pub fn cert(&self) -> PathBuf {
        self.dir().join("ca.crt")
    }

    /// The encrypted CA key, PEM `ENCRYPTED PRIVATE KEY`.
    pub fn key(&self) -> PathBuf {
        self.dir().join("ca.key")
    }

    /// Create the directories and refuse a secret inside the data folder.
    pub(crate) fn prepare(&self) -> Result<()> {
        fs::create_dir_all(self.dir()).map_err(io(self.dir()))?;
        let secret_dir = parent(&self.secret);
        if !secret_dir.exists() {
            create_private_dir(&secret_dir)?;
        }
        self.check_secret_outside()
    }

    pub(crate) fn check_secret_outside(&self) -> Result<()> {
        let data = fs::canonicalize(&self.data).map_err(io(&self.data))?;
        let secret_dir = parent(&self.secret);
        let secret_dir = fs::canonicalize(&secret_dir).map_err(io(&secret_dir))?;
        if secret_dir.starts_with(&data) {
            return Err(Error::SecretInDataDir {
                secret: self.secret.clone(),
                data: self.data.clone(),
            });
        }
        Ok(())
    }

    /// Read the secret.
    pub(crate) fn read_secret(&self) -> Result<String> {
        let s = fs::read_to_string(&self.secret).map_err(io(&self.secret))?;
        let s = s.trim();
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::BadSecret(self.secret.clone()));
        }
        Ok(s.to_owned())
    }
}

fn parent(p: &Path) -> PathBuf {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(io(dir))
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).map_err(io(dir))
}

/// Write a file that must not exist yet: write to a temporary name, sync,
/// rename, then sync the directory. `private` files get mode 0600 on Unix.
pub(crate) fn write_new(path: &Path, data: &[u8], private: bool) -> Result<()> {
    if path.exists() {
        return Err(Error::Exists(path.to_path_buf()));
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(&tmp)(e)),
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut f = opts.open(&tmp).map_err(io(&tmp))?;
    f.write_all(data).map_err(io(&tmp))?;
    f.sync_all().map_err(io(&tmp))?;
    drop(f);
    fs::rename(&tmp, path).map_err(io(path))?;
    sync_dir(&parent(path));
    Ok(())
}

/// Best effort: directories cannot be opened for syncing on Windows.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}
