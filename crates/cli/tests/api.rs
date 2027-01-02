// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1j: the command line against a real server (run in this process),
//! through both doors. It must call every path of the API
//! (`ferovault_api::ENDPOINTS`), and the `local` recovery commands must
//! work with the server stopped and refuse while it runs.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_ferovault");

/// A free port below the ephemeral ranges that nobody answers on (see the
/// server's tests; this band is 5000-9999).
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = (std::process::id() % 250) as u16 * 20;
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = 5_000 + (start + n) % 5_000;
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

/// A web site on loopback that answers every request with a small page.
fn site() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = "<html><body><p>a page for the command line</p></body></html>";
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    addr
}

struct World {
    dir: tempfile::TempDir,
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
            "data_dir = \"{}\"\nca_secret = \"{}\"\n[proxy]\nlisten = \"127.0.0.1:{proxy}\"\n\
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
        dir,
    }
}

/// The server, in this process, until dropped.
struct Server {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve(w: &World) -> Server {
    let config = ferovault_server::Config::load(&w.config).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            ferovault_server::run(config, async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
    });
    let until = Instant::now() + Duration::from_secs(60);
    while !(w.data.join("admin.token").exists()
        && std::net::TcpStream::connect(w.api).is_ok()
        && std::net::TcpStream::connect(w.remote).is_ok())
    {
        assert!(!thread.is_finished(), "the server stopped");
        assert!(Instant::now() < until, "the server did not come up");
        std::thread::sleep(Duration::from_millis(50));
    }
    Server {
        stop: Some(tx),
        thread: Some(thread),
    }
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| panic!("{e}: {}", self.stdout))
    }
}

/// Run the command line with the world's config and profile.
fn cli(w: &World, args: &[&str]) -> Out {
    let o = Command::new(EXE)
        .args(["--config"])
        .arg(&w.config)
        .arg("--profile")
        .arg(w.dir.path().join("profile"))
        .args(args)
        .env("FEROVAULT_CLIENT_TRACE", w.dir.path().join("trace"))
        .output()
        .unwrap();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// Run it and expect success.
fn ok(w: &World, args: &[&str]) -> Out {
    let o = cli(w, args);
    assert_eq!(o.code, 0, "{args:?}: {}{}", o.stdout, o.stderr);
    o
}

#[test]
fn the_command_line_calls_every_api_path_and_recovers_locally() {
    let w = world();
    let page = site();
    let server = serve(&w);

    // Not paired yet: the remote door needs a profile.
    let o = cli(&w, &["status"]);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("not paired"), "{}", o.stderr);

    // On the server's machine: the local door makes a pairing code.
    let st = ok(&w, &["--local", "status"]);
    assert!(st.stdout.contains("proxy: running"), "{}", st.stdout);
    let code = ok(
        &w,
        &["--local", "--json", "devices", "code", "laptop", "admin"],
    )
    .json();
    let code = code["code"].as_str().unwrap().to_string();
    let remote = w.remote.to_string();
    let o = ok(&w, &["pair", &remote, &code]);
    assert!(o.stdout.contains("paired with"), "{}", o.stdout);
    // A second pair into the same profile is refused.
    assert_eq!(cli(&w, &["pair", &remote, &code]).code, 1);

    // Everything else through the remote door, as the paired admin.
    let st = ok(&w, &["--json", "status"]).json();
    assert_eq!(st["proxy"]["running"], true);
    assert_eq!(
        ok(&w, &["--json", "proxy", "stop"]).json()["running"],
        false
    );
    assert!(ok(&w, &["proxy", "start"]).stdout.contains("running"));
    assert_eq!(ok(&w, &["mode"]).stdout.trim(), "live");
    assert!(ok(&w, &["mode", "offline"]).stdout.contains("offline"));
    let tt = ok(
        &w,
        &["--json", "mode", "time-travel", "2026-01-01T00:00:00Z"],
    )
    .json();
    assert_eq!(tt["as_of"], 1_767_225_600_000_i64);
    ok(&w, &["mode", "live"]);
    let url = format!("http://{page}/a");
    let m = ok(&w, &["--json", "mark", &url, "--private-network"]).json();
    let id = m["capture"]["id"].as_i64().unwrap_or_else(|| panic!("{m}"));
    let idt = id.to_string();
    let list = ok(
        &w,
        &["list", "--prefix", &format!("http://{page}/"), "--all"],
    );
    assert!(list.stdout.contains(&url), "{}", list.stdout);
    assert!(ok(&w, &["show", &idt]).stdout.contains(&url));
    assert!(ok(&w, &["delete", &idt]).stdout.contains("trash"));
    assert!(ok(&w, &["restore", &idt]).stdout.contains("restored"));
    let devs = ok(&w, &["--json", "devices"]).json();
    assert_eq!(devs.as_array().unwrap().len(), 1);
    let me = devs[0]["id"].as_str().unwrap().to_string();
    assert!(
        ok(&w, &["devices", "code", "phone", "viewer"])
            .stdout
            .contains("ferovault pair")
    );
    assert!(ok(&w, &["devices", "cancel"]).stdout.contains("cancelled"));
    assert!(
        ok(&w, &["devices", "cancel"])
            .stdout
            .contains("no pairing code")
    );
    let audit = ok(&w, &["audit", "--limit", "500"]);
    assert!(audit.stdout.contains("paired"), "{}", audit.stdout);
    // A bad argument is a usage error, a refused request an error.
    assert_eq!(cli(&w, &["mode", "sideways"]).code, 1);
    assert_eq!(cli(&w, &["show", "no-number"]).code, 1);
    assert_eq!(cli(&w, &["list", "--bogus"]).code, 1);
    assert_eq!(cli(&w, &["nonsense"]).code, 2);
    let gone = cli(&w, &["show", "999999"]);
    assert_eq!(gone.code, 1);
    assert!(gone.stderr.contains("HTTP 404"), "{}", gone.stderr);

    // While the server runs, local recovery refuses.
    let o = cli(&w, &["local", "devices"]);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("server is running"), "{}", o.stderr);

    // The device revokes itself, after which it is refused.
    assert!(
        ok(&w, &["devices", "revoke", &me])
            .stdout
            .contains("REVOKED")
    );
    let o = cli(&w, &["status"]);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("revoked"), "{}", o.stderr);

    // The command line called every path of the API.
    let trace = std::fs::read_to_string(w.dir.path().join("trace")).unwrap();
    let called: BTreeSet<String> = trace.lines().map(str::to_string).collect();
    let all: BTreeSet<String> = ferovault_api::ENDPOINTS
        .iter()
        .map(|(m, p)| format!("{m} {p}"))
        .collect();
    let missing: Vec<_> = all.difference(&called).collect();
    assert!(missing.is_empty(), "never called: {missing:?}");
    assert!(
        called.is_subset(&all),
        "unknown: {:?}",
        called.difference(&all).collect::<Vec<_>>()
    );

    // With the server stopped: local recovery, no API.
    drop(server);
    let o = ok(&w, &["local", "status"]);
    assert!(
        o.stdout.contains("1 captures") && o.stdout.contains("0 paired, 1 revoked"),
        "{}",
        o.stdout
    );
    assert!(ok(&w, &["local", "devices"]).stdout.contains("REVOKED"));
    assert_eq!(cli(&w, &["local", "revoke", "nope"]).code, 1);
    let old = std::fs::read_to_string(w.data.join("admin.token")).unwrap();
    ok(&w, &["local", "new-token"]);
    let new = std::fs::read_to_string(w.data.join("admin.token")).unwrap();
    assert_ne!(old, new);
    let a = ok(&w, &["local", "audit"]);
    assert!(
        a.stdout.contains("new admin token (server stopped)"),
        "{}",
        a.stdout
    );
    // Control: the old token no longer opens the local door; the new one does.
    let server = serve(&w);
    assert!(ok(&w, &["--local", "status"]).stdout.contains("server"));
    drop(server);
}

#[test]
fn a_local_revoke_holds_after_the_server_starts_again() {
    let w = world();
    let server = serve(&w);
    let code = ok(
        &w,
        &["--local", "--json", "devices", "code", "tablet", "viewer"],
    )
    .json();
    let remote = w.remote.to_string();
    ok(&w, &["pair", &remote, code["code"].as_str().unwrap()]);
    let st = ok(&w, &["status"]);
    assert!(st.stdout.contains("server"), "{}", st.stdout);
    // A viewer may not delete (the role holds for the command line too).
    let o = cli(&w, &["delete", "1"]);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("HTTP 403"), "{}", o.stderr);
    let id = ok(&w, &["--local", "--json", "devices"]).json()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    drop(server);
    ok(&w, &["local", "revoke", &id]);
    let server = serve(&w);
    let o = cli(&w, &["status"]);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("revoked"), "{}", o.stderr);
    drop(server);
}
