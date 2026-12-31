// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Install, check and remove the CA certificate in certificate stores.
//!
//! Every store is driven through the operating system's own tool, so this
//! code needs no platform libraries:
//!
//! | Store | Tool |
//! | --- | --- |
//! | Windows, machine or user `Root` | `certutil.exe` |
//! | macOS System or login keychain | `security` |
//! | Linux system store | an anchors directory and `update-ca-certificates` or `update-ca-trust` |
//! | NSS database (Chrome and Chromium on Linux, Firefox profiles) | NSS `certutil` (`libnss3-tools`, `nss-tools`) |
//!
//! Machine and system stores need administrator rights. The user stores on
//! Windows and macOS ask the user to confirm in a dialog, so they are not
//! for unattended use. On macOS 11 and later every root, also in the System
//! keychain, needs an approval in a dialog; without a logged-in user the
//! `security` command waits for it. Apple's only unattended way is an MDM
//! configuration profile. [`Store::install`] reads the trust settings back
//! and returns [`Error::ApprovalNeeded`] if the certificate is stored but
//! not trusted. The NSS tool can be set with `FEROVAULT_CERTUTIL`,
//! which matters on Windows, where `certutil` is Microsoft's tool.
//!
//! All commands go through a [`Runner`], so tests can check them without
//! touching a real store.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::io;
use crate::{CaCert, Error, Result, hex, random};

/// What a finished command returned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Exit status 0.
    pub success: bool,
    /// The exit status, for messages.
    pub status: String,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

/// Runs a program.
pub trait Runner {
    /// Run `program` with `args` and wait for it.
    fn run(&self, program: &str, args: &[String]) -> Result<Output>;
}

/// Runs real programs.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<Output> {
        let out = Command::new(program)
            .args(args)
            .output()
            .map_err(|source| Error::Spawn {
                program: program.to_owned(),
                source,
            })?;
        Ok(Output {
            success: out.status.success(),
            status: out.status.to_string(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

fn run_ok(r: &dyn Runner, program: &str, args: &[String]) -> Result<Output> {
    let out = r.run(program, args)?;
    if out.success {
        Ok(out)
    } else {
        let output = if out.stderr.trim().is_empty() {
            out.stdout.trim()
        } else {
            out.stderr.trim()
        };
        Err(Error::Command {
            command: format!("{program} {}", args.join(" ")),
            status: out.status,
            output: output.chars().take(2000).collect(),
        })
    }
}

/// The layout of a Linux system certificate store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxKind {
    /// Debian, Ubuntu and derivatives: `/usr/local/share/ca-certificates`.
    Debian,
    /// Fedora, RHEL and derivatives: `/etc/pki/ca-trust/source/anchors`.
    Fedora,
    /// Arch Linux: `/etc/ca-certificates/trust-source/anchors`.
    Arch,
    /// openSUSE and SLES: `/etc/pki/trust/anchors`.
    Suse,
}

impl LinuxKind {
    const ALL: [LinuxKind; 4] = [Self::Debian, Self::Fedora, Self::Arch, Self::Suse];

    fn anchors(self) -> &'static str {
        match self {
            Self::Debian => "usr/local/share/ca-certificates",
            Self::Fedora => "etc/pki/ca-trust/source/anchors",
            Self::Arch => "etc/ca-certificates/trust-source/anchors",
            Self::Suse => "etc/pki/trust/anchors",
        }
    }

    fn refresh(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Debian | Self::Suse => ("update-ca-certificates", &[]),
            Self::Fedora => ("update-ca-trust", &["extract"]),
            Self::Arch => ("update-ca-trust", &[]),
        }
    }
}

/// A certificate store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Store {
    /// The Windows `Root` store of the machine or of the current user.
    Windows {
        /// Local machine (administrator) rather than current user.
        machine: bool,
    },
    /// A macOS keychain, trusted as a root for TLS.
    MacOs {
        /// The keychain file.
        keychain: PathBuf,
        /// Admin trust settings (System keychain, needs root) rather than
        /// user trust settings.
        admin: bool,
    },
    /// The Linux system store.
    Linux {
        /// Its layout.
        kind: LinuxKind,
        /// The file system root, `/` except in tests.
        root: PathBuf,
    },
    /// An NSS database directory, used as `sql:<dir>`.
    Nss {
        /// The directory.
        dir: PathBuf,
        /// Create the database if it does not exist (Chrome's
        /// `~/.pki/nssdb`). Firefox profiles always have one.
        create: bool,
    },
}

impl fmt::Display for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Store::Windows { machine: true } => write!(f, "Windows machine Root store"),
            Store::Windows { machine: false } => write!(f, "Windows user Root store"),
            Store::MacOs { keychain, .. } => write!(f, "macOS keychain {}", keychain.display()),
            Store::Linux { kind, root } => {
                write!(
                    f,
                    "Linux system store ({kind:?}, {})",
                    root.join(kind.anchors()).display()
                )
            }
            Store::Nss { dir, .. } => write!(f, "NSS database {}", dir.display()),
        }
    }
}

/// The system store of this operating system, if one is known. Changing it
/// needs administrator rights.
pub fn system_store() -> Option<Store> {
    if cfg!(windows) {
        Some(Store::Windows { machine: true })
    } else if cfg!(target_os = "macos") {
        Some(Store::MacOs {
            keychain: "/Library/Keychains/System.keychain".into(),
            admin: true,
        })
    } else {
        Store::linux("/")
    }
}

/// The stores of the user whose home is `home`. On Linux these are Chrome's
/// NSS database and every Firefox profile; on Windows and macOS the user's
/// own store, which asks for confirmation.
pub fn user_stores(home: &Path) -> Vec<Store> {
    if cfg!(windows) {
        vec![Store::Windows { machine: false }]
    } else if cfg!(target_os = "macos") {
        vec![Store::MacOs {
            keychain: home.join("Library/Keychains/login.keychain-db"),
            admin: false,
        }]
    } else {
        let mut v = vec![Store::Nss {
            dir: home.join(".pki/nssdb"),
            create: true,
        }];
        for p in crate::firefox::profiles(home) {
            if p.path.join("cert9.db").exists() {
                v.push(Store::Nss {
                    dir: p.path,
                    create: false,
                });
            }
        }
        v
    }
}

/// The NSS `certutil`: `FEROVAULT_CERTUTIL`, or `certutil` on the path.
pub fn nss_tool() -> String {
    std::env::var("FEROVAULT_CERTUTIL").unwrap_or_else(|_| "certutil".into())
}

impl Store {
    /// The Linux system store under `root`, from the first anchors
    /// directory that exists.
    pub fn linux(root: impl Into<PathBuf>) -> Option<Store> {
        let root = root.into();
        LinuxKind::ALL
            .into_iter()
            .find(|k| root.join(k.anchors()).is_dir())
            .map(|kind| Store::Linux { kind, root })
    }

    /// True if changing this store needs administrator rights.
    pub fn needs_admin(&self) -> bool {
        match self {
            Store::Windows { machine } => *machine,
            Store::MacOs { admin, .. } => *admin,
            Store::Linux { .. } => true,
            Store::Nss { .. } => false,
        }
    }

    /// Add the certificate as a trusted root for TLS servers.
    pub fn install(&self, cert: &CaCert, r: &dyn Runner) -> Result<()> {
        match self {
            Store::Linux { kind, root } => {
                let path = linux_file(*kind, root, cert);
                fs::write(&path, cert.pem()).map_err(io(&path))?;
                let (prog, args) = kind.refresh();
                run_ok(r, prog, &strings(args))?;
                Ok(())
            }
            _ => {
                let file = TempCert::new(cert)?;
                let f = file.path_string();
                match self {
                    Store::Windows { machine } => {
                        let mut a = user_flag(*machine);
                        a.extend(strings(&["-f", "-addstore", "Root"]));
                        a.push(f);
                        run_ok(r, "certutil", &a)?;
                    }
                    Store::MacOs { keychain, admin } => {
                        let mut a = strings(&["add-trusted-cert"]);
                        if *admin {
                            a.push("-d".into());
                        }
                        a.extend(strings(&["-r", "trustRoot", "-p", "ssl", "-k"]));
                        a.push(path_string(keychain));
                        a.push(f);
                        run_ok(r, "security", &a)?;
                        // Since macOS 11 trust needs an approval in a dialog.
                        // Without one the command can still exit 0 and leave
                        // the certificate stored but not trusted, so read
                        // the trust settings back.
                        let mut d = strings(&["dump-trust-settings"]);
                        if *admin {
                            d.push("-d".into());
                        }
                        let out = r.run("security", &d)?;
                        let trusted = out.success
                            && out.stdout.lines().any(|l| {
                                l.split_once(':').is_some_and(|(k, v)| {
                                    k.trim().starts_with("Cert ") && v.trim() == cert.name()
                                })
                            });
                        if !trusted {
                            return Err(Error::ApprovalNeeded(self.to_string()));
                        }
                    }
                    Store::Nss { dir, create } => {
                        let tool = nss_tool();
                        let db = nss_db(dir);
                        if *create && !dir.join("cert9.db").exists() {
                            fs::create_dir_all(dir).map_err(io(dir))?;
                            run_ok(
                                r,
                                &tool,
                                &[
                                    "-N".into(),
                                    "-d".into(),
                                    db.clone(),
                                    "--empty-password".into(),
                                ],
                            )?;
                        }
                        run_ok(
                            r,
                            &tool,
                            &[
                                "-A".into(),
                                "-d".into(),
                                db,
                                "-n".into(),
                                cert.name().into(),
                                "-t".into(),
                                "C,,".into(),
                                "-i".into(),
                                f,
                            ],
                        )?;
                    }
                    Store::Linux { .. } => unreachable!(),
                }
                Ok(())
            }
        }
    }

    /// True if this certificate (by fingerprint) is in the store.
    pub fn is_installed(&self, cert: &CaCert, r: &dyn Runner) -> Result<bool> {
        match self {
            Store::Windows { machine } => {
                let mut a = user_flag(*machine);
                a.extend(strings(&["-store", "Root"]));
                a.push(hex(&cert.sha1()));
                Ok(r.run("certutil", &a)?.success)
            }
            Store::MacOs { keychain, .. } => {
                let out = r.run(
                    "security",
                    &[
                        "find-certificate".into(),
                        "-a".into(),
                        "-Z".into(),
                        "-c".into(),
                        cert.name().into(),
                        path_string(keychain),
                    ],
                )?;
                let want = hex(&cert.sha1()).to_ascii_uppercase();
                Ok(out.success
                    && out.stdout.lines().any(|l| {
                        l.trim()
                            .strip_prefix("SHA-1 hash:")
                            .is_some_and(|h| h.trim() == want)
                    }))
            }
            Store::Linux { kind, root } => Ok(linux_file(*kind, root, cert).exists()),
            Store::Nss { dir, .. } => {
                if !dir.join("cert9.db").exists() {
                    return Ok(false);
                }
                let out = r.run(
                    &nss_tool(),
                    &[
                        "-L".into(),
                        "-d".into(),
                        nss_db(dir),
                        "-n".into(),
                        cert.name().into(),
                        "-a".into(),
                    ],
                )?;
                Ok(out.success
                    && CaCert::from_pem(&out.stdout).is_ok_and(|c| c.sha256() == cert.sha256()))
            }
        }
    }

    /// Remove the certificate. Returns false if it was not there.
    pub fn remove(&self, cert: &CaCert, r: &dyn Runner) -> Result<bool> {
        if !self.is_installed(cert, r)? {
            return Ok(false);
        }
        match self {
            Store::Windows { machine } => {
                let mut a = user_flag(*machine);
                a.extend(strings(&["-delstore", "Root"]));
                a.push(hex(&cert.sha1()));
                run_ok(r, "certutil", &a)?;
            }
            Store::MacOs { keychain, admin } => {
                // Trust settings first; they outlive the certificate
                // otherwise. Failure here is not fatal.
                let file = TempCert::new(cert)?;
                let mut a = strings(&["remove-trusted-cert"]);
                if *admin {
                    a.push("-d".into());
                }
                a.push(file.path_string());
                let _ = r.run("security", &a)?;
                run_ok(
                    r,
                    "security",
                    &[
                        "delete-certificate".into(),
                        "-Z".into(),
                        hex(&cert.sha1()).to_ascii_uppercase(),
                        path_string(keychain),
                    ],
                )?;
            }
            Store::Linux { kind, root } => {
                let path = linux_file(*kind, root, cert);
                fs::remove_file(&path).map_err(io(&path))?;
                let (prog, args) = kind.refresh();
                run_ok(r, prog, &strings(args))?;
            }
            Store::Nss { dir, .. } => {
                // A nickname can be there more than once.
                for _ in 0..16 {
                    run_ok(
                        r,
                        &nss_tool(),
                        &[
                            "-D".into(),
                            "-d".into(),
                            nss_db(dir),
                            "-n".into(),
                            cert.name().into(),
                        ],
                    )?;
                    if !self.is_installed(cert, r)? {
                        break;
                    }
                }
            }
        }
        if self.is_installed(cert, r)? {
            return Err(Error::Command {
                command: format!("remove from {self}"),
                status: "done".into(),
                output: "the certificate is still there".into(),
            });
        }
        Ok(true)
    }
}

fn linux_file(kind: LinuxKind, root: &Path, cert: &CaCert) -> PathBuf {
    root.join(kind.anchors())
        .join(format!("ferovault-{}.crt", &hex(&cert.sha256())[..16]))
}

fn nss_db(dir: &Path) -> String {
    format!("sql:{}", dir.display())
}

fn user_flag(machine: bool) -> Vec<String> {
    if machine {
        vec![]
    } else {
        vec!["-user".into()]
    }
}

fn strings(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

fn path_string(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// The certificate in a temporary PEM file, removed on drop.
struct TempCert(PathBuf);

impl TempCert {
    fn new(cert: &CaCert) -> Result<Self> {
        let p = std::env::temp_dir().join(format!("ferovault-ca-{}.crt", hex(&random(8))));
        fs::write(&p, cert.pem()).map_err(io(&p))?;
        Ok(Self(p))
    }

    fn path_string(&self) -> String {
        path_string(&self.0)
    }
}

impl Drop for TempCert {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
