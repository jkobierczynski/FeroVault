// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Creating, loading and replacing the CA on disk.

use std::fs;

use ferovault_ca::{Authority, CaCert, CaFiles, Error};

fn files(t: &tempfile::TempDir) -> CaFiles {
    CaFiles::new(t.path().join("data"), t.path().join("secret/ca.secret"))
}

#[test]
fn created_ca_loads_again() {
    let t = tempfile::tempdir().unwrap();
    let f = files(&t);
    assert!(matches!(Authority::load(&f), Err(Error::Missing(_))));
    let ca = Authority::create(&f, "vault").unwrap();
    let again = Authority::load(&f).unwrap();
    assert_eq!(again.cert(), ca.cert());
    assert_eq!(&CaCert::from_file(&f.cert()).unwrap(), ca.cert());
    // A second create never overwrites.
    assert!(matches!(
        Authority::create(&f, "vault"),
        Err(Error::Exists(_))
    ));
    assert_eq!(Authority::load(&f).unwrap().cert(), ca.cert());
}

#[test]
fn key_is_encrypted_and_secret_is_separate() {
    let t = tempfile::tempdir().unwrap();
    let f = files(&t);
    let ca = Authority::create(&f, "vault").unwrap();
    let key = fs::read_to_string(f.key()).unwrap();
    assert!(
        key.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"),
        "{key}"
    );
    let secret = fs::read_to_string(&f.secret).unwrap();
    assert_eq!(secret.trim().len(), 64);
    // Nothing secret in the data folder.
    for e in walk(&f.data) {
        let body = fs::read(&e).unwrap();
        assert!(
            !body.windows(64).any(|w| w == secret.trim().as_bytes()),
            "{} holds the secret",
            e.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&f.secret), 0o600);
        assert_eq!(mode(&f.key()), 0o600);
        assert_eq!(mode(f.secret.parent().unwrap()), 0o700);
    }
    // Standard format: OpenSSL reads it with the secret, if it is here.
    if let Ok(out) = std::process::Command::new("openssl")
        .args(["pkey", "-pubout", "-in"])
        .arg(f.key())
        .arg("-passin")
        .arg(format!("file:{}", f.secret.display()))
        .output()
    {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let spki = String::from_utf8(out.stdout).unwrap();
        let cert = std::process::Command::new("openssl")
            .args(["x509", "-pubkey", "-noout", "-in"])
            .arg(f.cert())
            .output()
            .unwrap();
        assert_eq!(spki, String::from_utf8(cert.stdout).unwrap());
    }
    drop(ca);
}

#[test]
fn wrong_secret_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let f = files(&t);
    Authority::create(&f, "vault").unwrap();
    fs::write(&f.secret, format!("{}\n", "0".repeat(64))).unwrap();
    assert!(matches!(Authority::load(&f), Err(Error::Key(_))));
    fs::write(&f.secret, "short\n").unwrap();
    assert!(matches!(Authority::load(&f), Err(Error::BadSecret(_))));
}

#[test]
fn secret_inside_the_data_folder_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let data = t.path().join("data");
    for secret in [data.join("ca.secret"), data.join("ca/x/ca.secret")] {
        let f = CaFiles::new(&data, secret);
        assert!(matches!(
            Authority::create(&f, "v"),
            Err(Error::SecretInDataDir { .. })
        ));
    }
    // Also through a path that only looks outside.
    let f = CaFiles::new(&data, data.join("../data/ca.secret"));
    assert!(matches!(
        Authority::create(&f, "v"),
        Err(Error::SecretInDataDir { .. })
    ));
    // A sibling folder whose name starts the same is fine.
    let f = CaFiles::new(&data, t.path().join("data-secret/ca.secret"));
    Authority::create(&f, "v").unwrap();
}

#[test]
fn partial_ca_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let f = files(&t);
    Authority::create(&f, "vault").unwrap();
    fs::remove_file(f.cert()).unwrap();
    assert!(matches!(Authority::load(&f), Err(Error::Incomplete(_))));
    assert!(matches!(
        Authority::create(&f, "vault"),
        Err(Error::Exists(_))
    ));
    // destroy clears what is left; then a new CA can be made.
    assert_eq!(Authority::destroy(&f).unwrap(), None);
    Authority::create(&f, "vault").unwrap();
}

#[test]
fn foreign_certificate_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let f = files(&t);
    Authority::create(&f, "vault").unwrap();
    let other = Authority::generate("other", time::OffsetDateTime::now_utc()).unwrap();
    fs::write(f.cert(), other.cert().pem()).unwrap();
    assert!(matches!(Authority::load(&f), Err(Error::KeyMismatch)));
}

#[test]
fn replace_makes_a_new_ca_and_returns_the_old_one() {
    let t = tempfile::tempdir().unwrap();
    let f = files(&t);
    let old = Authority::create(&f, "vault").unwrap();
    let old_secret = fs::read_to_string(&f.secret).unwrap();
    let (new, was) = Authority::replace(&f, "vault").unwrap();
    assert_eq!(was.as_ref(), Some(old.cert()));
    assert_ne!(new.cert().sha256(), old.cert().sha256());
    assert_ne!(new.cert().name(), old.cert().name());
    assert_ne!(fs::read_to_string(&f.secret).unwrap(), old_secret);
    assert_eq!(Authority::load(&f).unwrap().cert(), new.cert());
}

#[test]
fn non_ca_certificates_are_refused() {
    let leaf = rcgen::generate_simple_self_signed(vec!["a.example".into()]).unwrap();
    assert!(matches!(
        CaCert::from_pem(&leaf.cert.pem()),
        Err(Error::Cert(_))
    ));
    assert!(CaCert::from_pem("not pem").is_err());
    assert!(CaCert::from_der(b"\x30\x03\x02\x01\x01").is_err());
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut v = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            v.extend(walk(&p));
        } else {
            v.push(p);
        }
    }
    v
}
