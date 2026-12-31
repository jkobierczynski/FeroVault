// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Certificate stores: the commands each store runs (with a fake runner),
//! the Linux system store in a temporary root, and a real NSS database when
//! the NSS `certutil` is installed.

use std::cell::RefCell;
use std::fs;
use std::path::Path;

use ferovault_ca::trust::{LinuxKind, Output, Runner, Store, SystemRunner};
use ferovault_ca::{Authority, CaCert, Error, hex};
use time::OffsetDateTime;

/// Records commands and answers from a script: `installed` decides the
/// answer to the checking commands.
struct Fake {
    log: RefCell<Vec<String>>,
    installed: RefCell<bool>,
    refuse_trust: RefCell<bool>,
    cert: CaCert,
}

impl Fake {
    fn new(cert: &CaCert) -> Self {
        Self {
            log: RefCell::new(Vec::new()),
            installed: RefCell::new(false),
            refuse_trust: RefCell::new(false),
            cert: cert.clone(),
        }
    }

    fn log(&self) -> Vec<String> {
        self.log.borrow_mut().drain(..).collect()
    }
}

impl Runner for Fake {
    fn run(&self, program: &str, args: &[String]) -> ferovault_ca::Result<Output> {
        // Temporary file names are random; show them as FILE.
        let shown: Vec<String> = args
            .iter()
            .map(|a| {
                if a.contains("ferovault-ca-") {
                    "FILE".to_owned()
                } else {
                    a.clone()
                }
            })
            .collect();
        self.log.borrow_mut().push(
            format!("{program} {}", shown.join(" "))
                .trim_end()
                .to_owned(),
        );
        let mut out = Output {
            success: true,
            status: "exit status: 0".into(),
            ..Default::default()
        };
        let sha1 = hex(&self.cert.sha1()).to_ascii_uppercase();
        match (program, args.first().map(String::as_str)) {
            ("certutil", _) if args.iter().any(|a| a == "-store") => {
                out.success = *self.installed.borrow();
            }
            ("certutil", _) if args.iter().any(|a| a == "-addstore") => {
                assert!(
                    fs::read_to_string(args.last().unwrap())
                        .unwrap()
                        .contains("BEGIN CERTIFICATE")
                );
                *self.installed.borrow_mut() = true;
            }
            ("certutil", _) if args.iter().any(|a| a == "-delstore") => {
                *self.installed.borrow_mut() = false;
            }
            ("security", Some("find-certificate")) => {
                if *self.installed.borrow() {
                    out.stdout = format!("SHA-256 hash: 00\nSHA-1 hash: {sha1}\nkeychain: x\n");
                } else {
                    out.success = false;
                }
            }
            ("security", Some("add-trusted-cert")) => *self.installed.borrow_mut() = true,
            ("security", Some("dump-trust-settings")) => {
                if *self.installed.borrow() && !*self.refuse_trust.borrow() {
                    out.stdout = format!(
                        "Number of trusted certs = 2\nCert 0: other\nCert 1: {}\n   Number of trust settings : 1\n",
                        self.cert.name()
                    );
                }
            }
            ("security", Some("delete-certificate")) => *self.installed.borrow_mut() = false,
            _ => {}
        }
        Ok(out)
    }
}

fn cert() -> CaCert {
    Authority::generate("test", OffsetDateTime::now_utc())
        .unwrap()
        .cert()
        .clone()
}

fn cycle(store: &Store, cert: &CaCert, r: &Fake) -> Vec<String> {
    assert!(!store.is_installed(cert, r).unwrap());
    store.install(cert, r).unwrap();
    assert!(store.is_installed(cert, r).unwrap());
    assert!(store.remove(cert, r).unwrap());
    assert!(!store.remove(cert, r).unwrap());
    r.log()
}

#[test]
fn windows_commands() {
    let c = cert();
    let sha1 = hex(&c.sha1());
    let r = Fake::new(&c);
    let log = cycle(&Store::Windows { machine: true }, &c, &r);
    assert_eq!(
        log,
        vec![
            format!("certutil -store Root {sha1}"),
            "certutil -f -addstore Root FILE".to_owned(),
            format!("certutil -store Root {sha1}"),
            format!("certutil -store Root {sha1}"),
            format!("certutil -delstore Root {sha1}"),
            format!("certutil -store Root {sha1}"),
            format!("certutil -store Root {sha1}"),
        ]
    );
    let log = cycle(&Store::Windows { machine: false }, &c, &r);
    assert!(
        log.iter().all(|l| l.starts_with("certutil -user ")),
        "{log:?}"
    );
}

#[test]
fn macos_commands() {
    let c = cert();
    let sha1 = hex(&c.sha1()).to_ascii_uppercase();
    let r = Fake::new(&c);
    let kc = "/Library/Keychains/System.keychain";
    let store = Store::MacOs {
        keychain: kc.into(),
        admin: true,
    };
    let find = format!("security find-certificate -a -Z -c {} {kc}", c.name());
    let log = cycle(&store, &c, &r);
    assert_eq!(
        log,
        vec![
            find.clone(),
            format!("security add-trusted-cert -d -r trustRoot -p ssl -k {kc} FILE"),
            "security dump-trust-settings -d".to_owned(),
            find.clone(),
            find.clone(),
            "security remove-trusted-cert -d FILE".to_owned(),
            format!("security delete-certificate -Z {sha1} {kc}"),
            find.clone(),
            find,
        ]
    );
    // Stored but not approved: reported, not claimed as trusted.
    let r = Fake::new(&c);
    *r.refuse_trust.borrow_mut() = true;
    assert!(matches!(
        store.install(&c, &r),
        Err(Error::ApprovalNeeded(_))
    ));
    // Another certificate with the same name is not ours.
    let other = cert();
    *r.installed.borrow_mut() = true;
    assert!(!store.is_installed(&other, &r).unwrap());
}

#[test]
fn linux_system_store_in_a_temporary_root() {
    let t = tempfile::tempdir().unwrap();
    assert_eq!(Store::linux(t.path()), None);
    fs::create_dir_all(t.path().join("etc/pki/ca-trust/source/anchors")).unwrap();
    let store = Store::linux(t.path()).unwrap();
    assert!(matches!(
        store,
        Store::Linux {
            kind: LinuxKind::Fedora,
            ..
        }
    ));
    let c = cert();
    let r = Fake::new(&c);
    let log = cycle(&store, &c, &r);
    assert_eq!(
        log,
        vec!["update-ca-trust extract", "update-ca-trust extract"]
    );

    fs::create_dir_all(t.path().join("usr/local/share/ca-certificates")).unwrap();
    let store = Store::linux(t.path()).unwrap();
    assert!(matches!(
        store,
        Store::Linux {
            kind: LinuxKind::Debian,
            ..
        }
    ));
    store.install(&c, &r).unwrap();
    let files: Vec<_> = fs::read_dir(t.path().join("usr/local/share/ca-certificates"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        files,
        vec![format!("ferovault-{}.crt", &hex(&c.sha256())[..16])]
    );
    let installed = CaCert::from_file(
        &t.path()
            .join("usr/local/share/ca-certificates")
            .join(&files[0]),
    )
    .unwrap();
    assert_eq!(installed, c);
    assert!(store.remove(&c, &r).unwrap());
    assert_eq!(
        r.log(),
        vec!["update-ca-certificates", "update-ca-certificates"]
    );
}

#[test]
fn failing_command_is_reported() {
    struct Failing;
    impl Runner for Failing {
        fn run(&self, _: &str, _: &[String]) -> ferovault_ca::Result<Output> {
            Ok(Output {
                success: false,
                status: "exit status: 5".into(),
                stdout: "Access is denied.".into(),
                stderr: String::new(),
            })
        }
    }
    let e = Store::Windows { machine: true }
        .install(&cert(), &Failing)
        .unwrap_err();
    match e {
        Error::Command {
            command,
            status,
            output,
        } => {
            assert!(
                command.starts_with("certutil -f -addstore Root "),
                "{command}"
            );
            assert_eq!(status, "exit status: 5");
            assert_eq!(output, "Access is denied.");
        }
        e => panic!("{e}"),
    }
}

/// The NSS tool, if this machine has it. On Windows `certutil` is another
/// program, so there only `FEROVAULT_CERTUTIL` counts.
fn nss_available() -> bool {
    if cfg!(windows) && std::env::var_os("FEROVAULT_CERTUTIL").is_none() {
        return false;
    }
    SystemRunner
        .run(&ferovault_ca::trust::nss_tool(), &["-H".into()])
        .is_ok()
}

#[test]
fn real_nss_database() {
    if !nss_available() {
        assert!(
            std::env::var_os("FEROVAULT_REQUIRE_NSS").is_none(),
            "FEROVAULT_REQUIRE_NSS is set but the NSS certutil is missing"
        );
        eprintln!("skipped: no NSS certutil");
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("nssdb");
    let store = Store::Nss {
        dir: dir.clone(),
        create: true,
    };
    let c = cert();
    let other = cert();
    let r = SystemRunner;
    assert!(!store.is_installed(&c, &r).unwrap());
    store.install(&c, &r).unwrap();
    store.install(&other, &r).unwrap();
    assert!(dir.join("cert9.db").exists());
    assert!(store.is_installed(&c, &r).unwrap());
    assert!(store.remove(&c, &r).unwrap());
    assert!(!store.is_installed(&c, &r).unwrap());
    // The other CA is untouched.
    assert!(store.is_installed(&other, &r).unwrap());
    // A store without a database is not created by a check.
    let empty = Store::Nss {
        dir: t.path().join("none"),
        create: false,
    };
    assert!(!empty.is_installed(&c, &r).unwrap());
    assert!(!Path::new(&t.path().join("none")).exists());
}
