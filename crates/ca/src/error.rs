// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

use std::path::PathBuf;

/// Errors from this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file operation failed.
    #[error("{path}: {source}")]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// The cause.
        source: std::io::Error,
    },
    /// A CA already exists where a new one was to be created.
    #[error("{0} already exists")]
    Exists(PathBuf),
    /// No CA has been created yet.
    #[error("no certificate authority in {0}")]
    Missing(PathBuf),
    /// Some of the CA files are missing, for example after a crash during
    /// creation.
    #[error("incomplete certificate authority: {0}")]
    Incomplete(String),
    /// The secret file would be inside the data folder.
    #[error("the key secret {secret} must be outside the data folder {data}")]
    SecretInDataDir {
        /// The secret file.
        secret: PathBuf,
        /// The data folder.
        data: PathBuf,
    },
    /// The secret file is not 64 hex digits.
    #[error("{0}: not a key secret")]
    BadSecret(PathBuf),
    /// The key could not be decrypted or read.
    #[error("CA key: {0}")]
    Key(String),
    /// The certificate could not be read, or is not a CA certificate.
    #[error("certificate: {0}")]
    Cert(String),
    /// The key does not belong to the certificate.
    #[error("the CA key does not match the CA certificate")]
    KeyMismatch,
    /// Certificate generation failed.
    #[error("certificate generation: {0}")]
    Generate(#[from] rcgen::Error),
    /// A leaf was asked for a name that is neither a DNS name nor an IP
    /// address.
    #[error("not a host name: {0:?}")]
    InvalidHost(String),
    /// A program could not be started.
    #[error("cannot run {program}: {source}")]
    Spawn {
        /// The program.
        program: String,
        /// The cause.
        source: std::io::Error,
    },
    /// A program ran and failed.
    #[error("{command} failed ({status}): {output}")]
    Command {
        /// The command line.
        command: String,
        /// The exit status.
        status: String,
        /// Its standard error, or standard output if that was empty.
        output: String,
    },
    /// The certificate was added but is not trusted: the system wants an
    /// approval that was not given (macOS).
    #[error("{0}: the certificate is stored but not trusted; it needs approval in the dialog")]
    ApprovalNeeded(String),
    /// No known system certificate store layout was found.
    #[error("no known system certificate store on this system")]
    NoSystemStore,
}

/// Result with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Error {
    let path = path.into();
    move |source| Error::Io { path, source }
}
