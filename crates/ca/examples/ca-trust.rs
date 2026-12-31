// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! End-to-end check of the CA in real certificate stores, used by CI.
//!
//! ```text
//! ca-trust init <data> <secret>
//! ca-trust install|remove|status <cert.pem> <store>
//! ca-trust os-verify <data> <secret> trusted|untrusted
//! ca-trust browser <data> <secret> trusted|untrusted
//! ```
//!
//! `<store>` is `system`, `user` (all user stores) or `nss:<dir>`.
//! `os-verify` checks a leaf for `ferovault.test` with the operating
//! system's verifier. `browser` serves that leaf on 127.0.0.1 and loads it
//! in headless Chrome (`CHROME` or the usual install path), with
//! `ferovault.test` mapped to 127.0.0.1. Exit status 1 means the
//! expectation failed.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ferovault_ca::trust::{Store, SystemRunner, system_store, user_stores};
use ferovault_ca::{Authority, CaCert, CaFiles, LeafCache, LeafOptions};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{ServerName, UnixTime};

const HOST: &str = "ferovault.test";
const MARKER: &str = "FEROVAULT-TRUST-OK";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match a.as_slice() {
        ["init", data, secret] => init(data, secret),
        [op @ ("install" | "remove" | "status"), cert, store] => stores(op, cert, store),
        ["os-verify", data, secret, want] => os_verify(data, secret, want == &"trusted"),
        ["browser", data, secret, want] => browser(data, secret, want == &"trusted"),
        _ => Err("usage: see the source".into()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

type R = Result<bool, Box<dyn std::error::Error>>;

fn init(data: &str, secret: &str) -> R {
    let ca = Authority::create(&CaFiles::new(data, secret), "ci")?;
    println!("{}\n{}", ca.cert().name(), ca.cert().fingerprint());
    Ok(true)
}

fn parse_stores(spec: &str) -> Result<Vec<Store>, String> {
    if spec == "system" {
        return system_store()
            .map(|s| vec![s])
            .ok_or_else(|| "no system store".into());
    }
    if spec == "user" {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or("no home directory")?;
        return Ok(user_stores(Path::new(&home)));
    }
    if let Some(dir) = spec.strip_prefix("nss:") {
        return Ok(vec![Store::Nss {
            dir: PathBuf::from(dir),
            create: true,
        }]);
    }
    Err(format!("unknown store {spec:?}"))
}

fn stores(op: &str, cert: &str, spec: &str) -> R {
    let cert = CaCert::from_file(Path::new(cert))?;
    let mut all = true;
    for s in parse_stores(spec)? {
        match op {
            "install" => {
                s.install(&cert, &SystemRunner)?;
                println!("installed in {s}");
            }
            "remove" => {
                let removed = s.remove(&cert, &SystemRunner)?;
                println!(
                    "{} {s}",
                    if removed {
                        "removed from"
                    } else {
                        "was not in"
                    }
                );
            }
            _ => {
                let there = s.is_installed(&cert, &SystemRunner)?;
                println!("{} {s}", if there { "present in" } else { "absent from" });
                all &= there;
            }
        }
    }
    Ok(all)
}

// rustls deprecates ring's provider for lacking post-quantum key exchange;
// that does not matter for this check.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn leaf(data: &str, secret: &str) -> Result<Arc<ferovault_ca::Leaf>, Box<dyn std::error::Error>> {
    let ca = Arc::new(Authority::load(&CaFiles::new(data, secret))?);
    Ok(LeafCache::new(ca, LeafOptions::default())?.get(HOST)?)
}

fn os_verify(data: &str, secret: &str, want: bool) -> R {
    let leaf = leaf(data, secret)?;
    let v = rustls_platform_verifier::Verifier::new(provider())?;
    let got = v.verify_server_cert(
        &leaf.chain[0],
        &leaf.chain[1..],
        &ServerName::try_from(HOST)?,
        &[],
        UnixTime::now(),
    );
    println!("operating system verifier: {got:?}");
    Ok(got.is_ok() == want)
}

fn browser(data: &str, secret: &str, want: bool) -> R {
    let leaf = leaf(data, secret)?;
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(leaf.chain.clone(), leaf.key())?,
    );
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let served = Arc::new(AtomicUsize::new(0));
    let connects = Arc::new(AtomicUsize::new(0));
    let s = served.clone();
    let n = connects.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            n.fetch_add(1, Ordering::SeqCst);
            let config = config.clone();
            let s = s.clone();
            std::thread::spawn(move || {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
                let Ok(tls) = rustls::ServerConnection::new(config) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(tls, conn);
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                // Read the request head; a failed handshake ends here.
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => return,
                        Ok(_) if line == "\r\n" => break,
                        Ok(_) => {}
                    }
                }
                let body = format!("<!doctype html><title>t</title><p id=m>{MARKER}</p>");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(resp.as_bytes()).is_ok() {
                    let _ = stream.flush();
                    s.fetch_add(1, Ordering::SeqCst);
                }
                stream.conn.send_close_notify();
                let _ = stream.flush();
            });
        }
    });

    let chrome = find_chrome().ok_or("no Chrome found; set CHROME")?;
    let profile =
        std::env::temp_dir().join(format!("ferovault-chrome-{}-{port}", std::process::id()));
    let mut cmd = Command::new(&chrome);
    cmd.args([
        "--headless",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        &format!("--user-data-dir={}", profile.display()),
        &format!("--host-resolver-rules=MAP {HOST} 127.0.0.1"),
        "--dump-dom",
        &format!("https://{HOST}:{port}/"),
    ]);
    if cfg!(target_os = "linux") {
        cmd.arg("--no-sandbox");
    }
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if start.elapsed() > Duration::from_secs(90) {
            let _ = child.kill();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let mut dom = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = std::io::Read::read_to_string(&mut out, &mut dom);
    }
    let _ = std::fs::remove_dir_all(&profile);
    let served = served.load(Ordering::SeqCst);
    let connects = connects.load(Ordering::SeqCst);
    let got = dom.contains(MARKER) && served > 0;
    println!(
        "{}: {} ({status:?}, {} bytes of DOM, {connects} connections, {served} responses)",
        chrome.display(),
        if got { "trusted" } else { "not trusted" },
        dom.len(),
    );
    // "Not trusted" only counts if the browser did reach the server.
    if !want && connects == 0 {
        return Err("the browser never connected".into());
    }
    Ok(got == want)
}

fn find_chrome() -> Option<PathBuf> {
    if let Some(c) = std::env::var_os("CHROME") {
        return Some(c.into());
    }
    let fixed: &[&str] = if cfg!(windows) {
        &[
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ]
    } else if cfg!(target_os = "macos") {
        &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    } else {
        &[]
    };
    if let Some(p) = fixed.iter().map(PathBuf::from).find(|p| p.exists()) {
        return Some(p);
    }
    let path = std::env::var_os("PATH")?;
    for name in [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
    ] {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}
