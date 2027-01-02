// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1i: pairing over the remote door, roles, revocation and the audit
//! log, against the real server program.
//!
//! The device side is written out here with `ferovault_pairing` and
//! rustls, as the CLI (step 1j) and the extension will do it.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferovault_api as api;
use ferovault_pairing as pairing;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

const EXE: &str = env!("CARGO_BIN_EXE_ferovault-server");

/// A free port outside the ephemeral ranges (see tests/api.rs), in a
/// different band.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = (std::process::id() % 500) as u16 * 20;
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = 10_000 + (start + n) % 10_000;
        // Free to bind, and nobody answers on it (a listener on another
        // address of the same port would still take our connections).
        if TcpListener::bind(("127.0.0.1", p)).is_ok()
            && std::net::TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], p)),
                Duration::from_millis(200),
            )
            .is_err()
        {
            return p;
        }
    }
}

struct World {
    _dir: tempfile::TempDir,
    config: PathBuf,
    data: PathBuf,
    api: SocketAddr,
    remote: SocketAddr,
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let (api, proxy, remote) = (free_port(), free_port(), free_port());
    let config = dir.path().join("ferovault.toml");
    let q = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
    std::fs::write(
        &config,
        format!(
            "data_dir = \"{}\"\nca_secret = \"{}\"\n[proxy]\nlisten = \"127.0.0.1:{proxy}\"\nstart = false\n\
             [api]\nlisten = \"127.0.0.1:{api}\"\nremote = \"127.0.0.1:{remote}\"\n",
            q(&data),
            q(&dir.path().join("secret").join("ca.secret")),
        ),
    )
    .unwrap();
    World {
        config,
        data,
        api: format!("127.0.0.1:{api}").parse().unwrap(),
        remote: format!("127.0.0.1:{remote}").parse().unwrap(),
        _dir: dir,
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(w: &World) -> Running {
    let child = Command::new(EXE)
        .args(["run", "--config"])
        .arg(&w.config)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut r = Running(child);
    let until = Instant::now() + Duration::from_secs(60);
    // Our server answers only after it wrote the admin token; a port that
    // answers before that is someone else's.
    loop {
        if let Some(st) = r.0.try_wait().unwrap() {
            panic!("the server exited: {st}");
        }
        let up = std::net::TcpStream::connect(w.api).is_ok()
            && std::net::TcpStream::connect(w.remote).is_ok()
            && w.data.join("admin.token").exists();
        if up {
            break;
        }
        assert!(Instant::now() < until, "the API did not come up");
        std::thread::sleep(Duration::from_millis(50));
    }
    r
}

/// One request on an open stream: status and JSON body (Null if empty).
async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    s: &mut S,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Value) {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in headers {
        req += &format!("{k}: {v}\r\n");
    }
    req += &format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let head_end = loop {
        let mut b = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(30), s.read(&mut b))
            .await
            .expect("an answer in time")
            .unwrap();
        assert!(
            n > 0,
            "the connection closed: {}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&b[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let status: u16 = head[9..12].parse().unwrap();
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().unwrap())
        })
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let mut b = [0u8; 4096];
        let n = s.read(&mut b).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&b[..n]);
    }
    let body = &buf[head_end..head_end + len];
    let v = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(body).into()))
    };
    (status, v)
}

/// The local door, as an administrator.
async fn local(w: &World, method: &str, path: &str, body: &str) -> (u16, Value) {
    let token = std::fs::read_to_string(w.data.join("admin.token")).unwrap();
    let mut s = tokio::net::TcpStream::connect(w.api).await.unwrap();
    let auth = format!("Bearer {}", token.trim());
    exchange(
        &mut s,
        &w.api.to_string(),
        method,
        &format!("/api/v1{path}"),
        &[("Authorization", &auth), ("Connection", "close")],
        body,
    )
    .await
}

/// Accepts any server certificate and keeps it: a device before pairing.
#[derive(Debug)]
struct Grab(Mutex<Option<Vec<u8>>>, Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for Grab {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(end.to_vec());
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.1.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.1.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.1.signature_verification_algorithms.supported_schemes()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
}

/// How a device is configured on the remote door.
#[derive(Clone)]
enum Cred {
    /// Not paired: any server certificate, none of its own.
    None(Arc<Grab>),
    /// A paired certificate device: trusts the admin CA only.
    Cert {
        ca: CertificateDer<'static>,
        cert: CertificateDer<'static>,
        key: Arc<PrivateKeyDer<'static>>,
    },
    /// A token device: trusts the admin CA only.
    Token {
        ca: CertificateDer<'static>,
        token: String,
        origin: String,
    },
}

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

async fn connect(w: &World, c: &Cred) -> Result<Tls, std::io::Error> {
    let cfg = match c {
        Cred::None(g) => builder()
            .dangerous()
            .with_custom_certificate_verifier(g.clone())
            .with_no_client_auth(),
        Cred::Cert { ca, cert, key } => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.clone()).unwrap();
            builder()
                .with_root_certificates(roots)
                .with_client_auth_cert(vec![cert.clone()], key.clone_key())
                .unwrap()
        }
        Cred::Token { ca, .. } => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.clone()).unwrap();
            builder()
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
    };
    let tcp = tokio::net::TcpStream::connect(w.remote).await?;
    let name = ServerName::IpAddress(w.remote.ip().into());
    TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await
}

async fn remote_on(
    s: &mut Tls,
    w: &World,
    c: &Cred,
    method: &str,
    path: &str,
    body: &str,
) -> (u16, Value) {
    let mut h = vec![];
    let auth;
    if let Cred::Token { token, origin, .. } = c {
        auth = format!("Bearer {token}");
        h.push(("Authorization", auth.as_str()));
        h.push(("Origin", origin.as_str()));
    }
    exchange(
        s,
        &w.remote.to_string(),
        method,
        &format!("/api/v1{path}"),
        &h,
        body,
    )
    .await
}

async fn remote(w: &World, c: &Cred, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut s = connect(w, c).await.unwrap();
    remote_on(&mut s, w, c, method, path, body).await
}

/// What a pairing attempt ended with.
struct Attempt {
    status: u16,
    body: Value,
    /// For a certificate device: its key.
    key: Option<PrivateKeyDer<'static>>,
    /// The server certificate the device saw.
    server_cert: Vec<u8>,
}

/// Pair as a device: `code` to enter, `origin` for a token device (no
/// certificate request), `claimed_cert` to confirm a certificate other than
/// the one seen (a machine in the middle).
async fn pair(
    w: &World,
    code: &str,
    origin: Option<&str>,
    claimed_cert: Option<[u8; 32]>,
) -> Attempt {
    let grab = Arc::new(Grab(Mutex::new(None), provider()));
    let c = Cred::None(grab.clone());
    let (dev, msg) = pairing::Device::start(code).unwrap();
    let body = json!({ "msg": pairing::hex(&msg) }).to_string();
    let (st, v) = remote(w, &c, "POST", "/pair/start", &body).await;
    assert_eq!(st, 200, "{v}");
    let session = v["session"].as_str().unwrap().to_string();
    let key = dev
        .finish(&pairing::unhex(v["msg"].as_str().unwrap()).unwrap())
        .unwrap();
    let seen = grab.0.lock().unwrap().clone().unwrap();
    let fp = claimed_cert.unwrap_or(pairing::sha256(&seen));
    let (dkey, csr) = match origin {
        None => {
            let (k, c) = ferovault_ca::admin::device_request().unwrap();
            (Some(k), Some(c))
        }
        Some(_) => (None, None),
    };
    let confirm = key.device_confirm(&fp, &api::PairFinish::confirmed(&session, csr.as_deref()));
    let body = serde_json::to_string(&api::PairFinish {
        session,
        csr,
        confirm: pairing::hex(&confirm),
    })
    .unwrap();
    let mut s = connect(w, &c).await.unwrap();
    let h: Vec<(&str, &str)> = origin.map(|o| ("Origin", o)).into_iter().collect();
    let (status, body) = exchange(
        &mut s,
        &w.remote.to_string(),
        "POST",
        "/api/v1/pair/finish",
        &h,
        &body,
    )
    .await;
    if status == 200 {
        // The device checks the server's confirmation before trusting it.
        let p: api::Paired = serde_json::from_value(body.clone()).unwrap();
        key.check_server(
            &pairing::sha256(&seen),
            &p.confirmed(),
            &pairing::unhex(&p.confirm).unwrap(),
        )
        .expect("the server's confirmation");
        // And the admin CA it sends signed the certificate it saw.
        let ca = CertificateDer::from_pem_slice(p.ca.as_bytes()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca).unwrap();
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap()
            .verify_server_cert(
                &CertificateDer::from(seen.clone()),
                &[],
                &ServerName::IpAddress(w.remote.ip().into()),
                &[],
                UnixTime::now(),
            )
            .expect("the server certificate is from the admin CA");
    }
    Attempt {
        status,
        body,
        key: dkey,
        server_cert: seen,
    }
}

async fn new_code(w: &World, name: &str, role: &str) -> String {
    let (st, v) = local(
        w,
        "POST",
        "/devices/pairing",
        &json!({"name": name, "role": role}).to_string(),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["remote"], w.remote.to_string());
    v["code"].as_str().unwrap().to_string()
}

fn cert_cred(a: &Attempt) -> Cred {
    let p: api::Paired = serde_json::from_value(a.body.clone()).unwrap();
    Cred::Cert {
        ca: CertificateDer::from_pem_slice(p.ca.as_bytes()).unwrap(),
        cert: CertificateDer::from_pem_slice(p.certificate.unwrap().as_bytes()).unwrap(),
        key: Arc::new(a.key.as_ref().unwrap().clone_key()),
    }
}

fn actions(v: &Value) -> Vec<(String, String, u64)> {
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["device"].as_str().unwrap().to_string(),
                e["action"].as_str().unwrap().to_string(),
                e["status"].as_u64().unwrap(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_device_pairs_keeps_to_its_role_and_is_refused_once_revoked() {
    let w = world();
    let _s = start(&w);
    let code = new_code(&w, "laptop", "viewer").await;
    let a = pair(&w, &code, None, None).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["device"]["role"], "viewer");
    assert_eq!(a.body["device"]["kind"], "certificate");
    assert!(a.body.get("token").is_none());
    let id = a.body["device"]["id"].as_str().unwrap().to_string();
    let dev = cert_cred(&a);
    // The code is used up.
    let none = Cred::None(Arc::new(Grab(Mutex::new(None), provider())));
    let (_, msg) = pairing::Device::start(&code).unwrap();
    let body = json!({ "msg": pairing::hex(&msg) }).to_string();
    assert_eq!(remote(&w, &none, "POST", "/pair/start", &body).await.0, 403);

    // With its certificate, checking the server against the admin CA.
    let (st, v) = remote(&w, &dev, "GET", "/status", "").await;
    assert_eq!(st, 200, "{v}");
    // A viewer cannot delete, set the mode or stop the proxy.
    assert_eq!(remote(&w, &dev, "DELETE", "/captures/1", "").await.0, 403);
    assert_eq!(
        remote(&w, &dev, "PUT", "/mode", r#"{"mode":"offline"}"#)
            .await
            .0,
        403
    );
    assert_eq!(remote(&w, &dev, "POST", "/proxy/stop", "").await.0, 403);
    assert_eq!(remote(&w, &dev, "GET", "/devices", "").await.0, 403);
    // Control: without a certificate the remote door wants pairing.
    assert_eq!(remote(&w, &none, "GET", "/status", "").await.0, 401);

    // Revoking ends even a connection already open.
    let mut open = connect(&w, &dev).await.unwrap();
    assert_eq!(
        remote_on(&mut open, &w, &dev, "GET", "/status", "").await.0,
        200
    );
    let (st, v) = local(&w, "POST", &format!("/devices/{id}/revoke"), "").await;
    assert_eq!(st, 200, "{v}");
    assert!(v["revoked_at"].as_i64().is_some());
    let (st, v) = remote_on(&mut open, &w, &dev, "GET", "/status", "").await;
    assert_eq!(st, 403, "{v}");
    assert!(v["error"].as_str().unwrap().contains("revoked"));
    assert_eq!(remote(&w, &dev, "GET", "/status", "").await.0, 403);

    // The audit log has it all, newest first.
    let (st, v) = local(&w, "GET", "/audit?limit=100", "").await;
    assert_eq!(st, 200);
    let a = actions(&v);
    let has = |dev: &str, act: &str, status: u64| {
        a.iter().any(|x| x.0 == dev && x.1 == act && x.2 == status)
    };
    assert!(has("local", "POST /api/v1/devices/pairing", 200), "{a:?}");
    assert!(has(&id, "paired", 200), "{a:?}");
    assert!(has(&id, "DELETE /api/v1/captures/1", 403), "{a:?}");
    assert!(
        has("local", &format!("POST /api/v1/devices/{id}/revoke"), 200),
        "{a:?}"
    );
    assert!(
        has(&id, "refused: revoked: GET /api/v1/status", 403),
        "{a:?}"
    );
    assert!(
        has("", "refused: not paired: GET /api/v1/status", 401),
        "{a:?}"
    );
    // A device list shows it revoked.
    let (_, v) = local(&w, "GET", "/devices", "").await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert!(v[0]["revoked_at"].is_i64());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_extension_pairs_with_a_token_and_cannot_delete() {
    let w = world();
    let _s = start(&w);
    let origin = "moz-extension://5f0c1d2e-aaaa-bbbb-cccc-0123456789ab";
    let code = new_code(&w, "Firefox", "archiver").await;
    let a = pair(&w, &code, Some(origin), None).await;
    assert_eq!(a.status, 200, "{}", a.body);
    let p: api::Paired = serde_json::from_value(a.body.clone()).unwrap();
    assert_eq!(p.device.kind, api::DeviceKind::Token);
    assert_eq!(p.device.origin.as_deref(), Some(origin));
    assert!(p.certificate.is_none());
    let ca = CertificateDer::from_pem_slice(p.ca.as_bytes()).unwrap();
    let ext = Cred::Token {
        ca: ca.clone(),
        token: p.token.clone().unwrap(),
        origin: origin.into(),
    };
    assert_eq!(remote(&w, &ext, "GET", "/status", "").await.0, 200);
    // An archiver sets the mode...
    let (st, v) = remote(&w, &ext, "PUT", "/mode", r#"{"mode":"offline"}"#).await;
    assert_eq!(st, 200, "{v}");
    // ...but does not delete, stop the proxy or pair devices.
    let (st, v) = remote(&w, &ext, "DELETE", "/captures/1", "").await;
    assert_eq!(st, 403, "{v}");
    assert!(v["error"].as_str().unwrap().contains("admin"), "{v}");
    assert_eq!(remote(&w, &ext, "POST", "/proxy/stop", "").await.0, 403);
    assert_eq!(
        remote(
            &w,
            &ext,
            "POST",
            "/devices/pairing",
            r#"{"name":"x","role":"admin"}"#
        )
        .await
        .0,
        403
    );
    // Control: the administrator's delete passes the role check (and finds
    // no capture).
    assert_eq!(local(&w, "DELETE", "/captures/1", "").await.0, 404);
    // The token works only from its own origin.
    let other = Cred::Token {
        ca: ca.clone(),
        token: p.token.clone().unwrap(),
        origin: "chrome-extension://abcdefghijklmnop".into(),
    };
    assert_eq!(remote(&w, &other, "GET", "/status", "").await.0, 403);
    let page = Cred::Token {
        ca,
        token: p.token.clone().unwrap(),
        origin: "https://evil.example".into(),
    };
    assert_eq!(remote(&w, &page, "GET", "/status", "").await.0, 403);
    let mut s = connect(&w, &ext).await.unwrap();
    let auth = format!("Bearer {}", p.token.unwrap());
    let (st, _) = exchange(
        &mut s,
        &w.remote.to_string(),
        "GET",
        "/api/v1/status",
        &[("Authorization", &auth)],
        "",
    )
    .await;
    assert_eq!(st, 403, "no Origin");
    // A web page cannot pair as an extension.
    let code = new_code(&w, "page", "archiver").await;
    let a = pair(&w, &code, Some("https://evil.example"), None).await;
    assert_eq!(a.status, 400, "{}", a.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_and_a_machine_in_the_middle_are_refused() {
    let w = world();
    let _s = start(&w);
    let code = new_code(&w, "phone", "admin").await;
    let wrong = format!("{:08}", (code.parse::<u32>().unwrap() + 1) % 100_000_000);
    let a = pair(&w, &wrong, None, None).await;
    assert_eq!(a.status, 403, "{}", a.body);
    assert!(
        a.body["error"].as_str().unwrap().contains("2 tries left"),
        "{}",
        a.body
    );
    // The right code, but the device saw another certificate (someone
    // ending TLS in the middle): refused too.
    let a = pair(&w, &code, None, Some([0; 32])).await;
    assert_eq!(a.status, 403, "{}", a.body);
    assert!(
        a.body["error"].as_str().unwrap().contains("1 tries left"),
        "{}",
        a.body
    );
    // Control: the right code and the real certificate pair.
    let a = pair(&w, &code, None, None).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["device"]["role"], "admin");
    // The paired admin device can list devices over the remote door.
    let dev = cert_cred(&a);
    let (st, v) = remote(&w, &dev, "GET", "/devices", "").await;
    assert_eq!(st, 200, "{v}");
    let _ = a.server_cert;
    let (_, v) = local(&w, "GET", "/audit", "").await;
    let n = actions(&v)
        .iter()
        .filter(|x| x.1 == "pairing: wrong code or certificate")
        .count();
    assert_eq!(n, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_is_only_on_the_remote_door_and_codes_need_it() {
    let w = world();
    let _s = start(&w);
    let (st, _) = local(&w, "POST", "/pair/start", r#"{"msg":"00"}"#).await;
    assert_eq!(st, 404);
    // No code waiting: refused.
    let (dev, msg) = pairing::Device::start("12345678").unwrap();
    drop(dev);
    let none = Cred::None(Arc::new(Grab(Mutex::new(None), provider())));
    let (st, v) = remote(
        &w,
        &none,
        "POST",
        "/pair/start",
        &json!({"msg": pairing::hex(&msg)}).to_string(),
    )
    .await;
    assert_eq!(st, 403, "{v}");
    // A cancelled code is gone.
    new_code(&w, "x", "viewer").await;
    assert_eq!(local(&w, "DELETE", "/devices/pairing", "").await.0, 204);
    assert_eq!(local(&w, "DELETE", "/devices/pairing", "").await.0, 404);
    let (st, _) = remote(
        &w,
        &none,
        "POST",
        "/pair/start",
        &json!({"msg": pairing::hex(&msg)}).to_string(),
    )
    .await;
    assert_eq!(st, 403);
}
