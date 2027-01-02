// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! `ferovault local`: recovery without the API, on the server's data
//! folder, while the server is stopped.
//!
//! The store's lock proves the server is stopped: these commands open the
//! store first and refuse while the server holds it, because the server
//! keeps the device list in memory and would write over a change.

use ferovault_server::devices::{Devices, Who};

use crate::remote::{Global, audit_line, print_device};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The data folder, with the server stopped: the store is held open for
/// as long as the returned value lives.
fn stopped(g: &Global) -> Result<(ferovault_server::Config, ferovault_store::Store), String> {
    let c = g.server_config()?;
    let store = ferovault_store::Store::open(c.data_dir.join("store")).map_err(|e| match e {
        ferovault_store::Error::Locked(_) => "the server is running; stop it first, or use the \
                                             API (--local on the server)"
            .to_string(),
        e => format!("{}: {e}", c.data_dir.display()),
    })?;
    Ok((c, store))
}

fn who() -> Who {
    Who {
        id: "local".into(),
        name: "ferovault local (server stopped)".into(),
        role: ferovault_api::Role::Admin,
    }
}

/// Run a `local` command; None if `a` is not one.
pub fn run(g: &Global, a: &[&str]) -> Option<Result<(), String>> {
    let r = match a {
        ["local", "status"] => status(g),
        ["local", "devices"] => devices(g),
        ["local", "revoke", id] => revoke(g, id),
        ["local", "audit"] => audit(g),
        ["local", "new-token"] => new_token(g),
        _ => return None,
    };
    Some(r)
}

fn status(g: &Global) -> Result<(), String> {
    let (c, store) = stopped(g)?;
    let s = store.stats().map_err(|e| e.to_string())?;
    let trashed = store.trashed().map_err(|e| e.to_string())?.len();
    let devs = Devices::open(&c.data_dir)
        .map_err(|e| e.to_string())?
        .list();
    let live = devs.iter().filter(|d| d.revoked_at.is_none()).count();
    println!("data folder: {} (server stopped)", c.data_dir.display());
    println!(
        "store: {} captures ({trashed} in the trash), {} bytes stored",
        s.captures, s.stored_bytes
    );
    println!("devices: {live} paired, {} revoked", devs.len() - live);
    Ok(())
}

fn devices(g: &Global) -> Result<(), String> {
    let (c, _store) = stopped(g)?;
    let d = Devices::open(&c.data_dir).map_err(|e| e.to_string())?;
    let list = d.list();
    if g.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&list).expect("serialises")
        );
    } else {
        for x in &list {
            print_device(x);
        }
    }
    Ok(())
}

fn revoke(g: &Global, id: &str) -> Result<(), String> {
    let (c, _store) = stopped(g)?;
    let d = Devices::open(&c.data_dir).map_err(|e| e.to_string())?;
    let now = now_ms();
    let dev = d
        .revoke(id, now)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no device {id}"))?;
    d.audit(
        Some(&who()),
        &format!("revoke {id} (server stopped)"),
        200,
        None,
        now,
    );
    print!("revoked: ");
    print_device(&dev);
    Ok(())
}

fn audit(g: &Global) -> Result<(), String> {
    let (c, _store) = stopped(g)?;
    let d = Devices::open(&c.data_dir).map_err(|e| e.to_string())?;
    let p = d
        .audit_page(None, ferovault_api::MAX_PAGE)
        .map_err(|e| e.to_string())?;
    for e in &p.entries {
        println!("{}", audit_line(e));
    }
    Ok(())
}

fn new_token(g: &Global) -> Result<(), String> {
    let (c, _store) = stopped(g)?;
    let p = c.data_dir.join(ferovault_api::TOKEN_FILE);
    match std::fs::remove_file(&p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", p.display())),
    }
    ferovault_server::token::ensure(&p).map_err(|e| e.to_string())?;
    Devices::open(&c.data_dir)
        .map_err(|e| e.to_string())?
        .audit(
            Some(&who()),
            "new admin token (server stopped)",
            200,
            None,
            now_ms(),
        );
    println!(
        "a new admin token is in {}; the old one no longer works",
        p.display()
    );
    Ok(())
}
