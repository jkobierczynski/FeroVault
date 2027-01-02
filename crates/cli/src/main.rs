// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The FeroVault command-line tool.
//!
//! ```text
//! ferovault --version
//! ferovault rules check FILE
//! ferovault rules dry-run FILE RULE [--store DIR]
//! ferovault compare captures OLD NEW --store DIR [--highlight OUT.png]
//! ferovault compare site PREFIX OLD_FROM..OLD_TO NEW_FROM..NEW_TO --store DIR
//! ferovault compare images OLD.png NEW.png [--highlight OUT.png]
//! ferovault cleanup preview --rules FILE --store DIR
//! ferovault cleanup apply --rules FILE --store DIR
//!
//! ferovault status
//! ferovault proxy start|stop
//! ferovault mode [live|live-with-fallback|archive-first|offline]
//! ferovault mode time-travel TIME
//! ferovault list [--prefix URL] [--limit N] [--before ID] [--all]
//! ferovault show ID
//! ferovault delete ID
//! ferovault restore ID
//! ferovault mark URL [--private-network]
//! ferovault pair SERVER CODE
//! ferovault devices
//! ferovault devices code NAME viewer|archiver|admin
//! ferovault devices cancel
//! ferovault devices revoke ID
//! ferovault audit [--limit N] [--before SEQ]
//!
//! ferovault local status|devices|audit|new-token
//! ferovault local revoke ID
//! ```
//!
//! The commands in the second group go through the server's admin API.
//! By default they use this device's profile (written by `pair`) and the
//! remote door. With `--local` they use the local door and the admin token
//! from the server's data folder; that needs read access to it, so it is
//! for the server's own machine. `--config FILE` names the server config
//! (default: the user's, then the system's). `--profile DIR` names another
//! profile folder. `--json` prints the API's answer as JSON.
//!
//! `local` commands work without the API, on the data folder, while the
//! server is stopped: the device list, revoking a device, the audit log,
//! and a new admin token. They are the way back in when every paired
//! device is lost and the local door is not reachable.
//!
//! `rules dry-run` lists the URLs already in the store (opened read-only
//! by path; the server must not hold it) that the rule covers, with the
//! rule that decides each one. The sample crawl comes with the crawler.
//!
//! `compare captures` compares two captures by id with all five steps
//! (screenshots when both have one). `compare site` compares the pages
//! under a URL prefix captured in two periods (RFC 3339 times, for example
//! `2026-01-01T00:00:00Z..2026-01-02T00:00:00Z`): added, removed and
//! changed pages. `compare images` compares two screenshots. The store is
//! opened by path; the server must not hold it.
//!
//! `cleanup preview` lists what a cleanup with the rule file's quotas and
//! retention would remove, and why; `cleanup apply` removes exactly that,
//! then reclaims the space.

mod cleanup;
mod local;
mod remote;

use std::process::ExitCode;

use ferovault_compare::{archive, visual};
use ferovault_rules::{RuleSet, Seen, dry_run};

const NAME: &str = "ferovault";

const USAGE: &str = "usage:
  ferovault --version
  ferovault rules check FILE
  ferovault rules dry-run FILE RULE [--store DIR]
  ferovault compare captures OLD NEW --store DIR [--highlight OUT.png]
  ferovault compare site PREFIX OLD_FROM..OLD_TO NEW_FROM..NEW_TO --store DIR
  ferovault compare images OLD.png NEW.png [--highlight OUT.png]
  ferovault cleanup preview --rules FILE --store DIR
  ferovault cleanup apply --rules FILE --store DIR
  ferovault [--local] [--config FILE] [--profile DIR] [--json] COMMAND
    status | proxy start|stop | mode [MODE | time-travel TIME]
    list [--prefix URL] [--limit N] [--before ID] [--all] | show ID
    delete ID | restore ID | mark URL [--private-network]
    pair SERVER CODE | devices | devices code NAME ROLE
    devices cancel | devices revoke ID | audit [--limit N] [--before SEQ]
  ferovault [--config FILE] local status|devices|audit|new-token
  ferovault [--config FILE] local revoke ID";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let g = match remote::Global::take(&mut args) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Some(r) = remote::run(&g, &a).or_else(|| local::run(&g, &a)) {
        return done(r);
    }
    match a.as_slice() {
        ["--version" | "-V"] => {
            println!("{NAME} {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["rules", "check", file] => check(file),
        ["rules", "dry-run", file, rule] => dry(file, rule, None),
        ["rules", "dry-run", file, rule, "--store", dir] => dry(file, rule, Some(dir)),
        ["compare", "captures", old, new, "--store", dir] => done(captures(old, new, dir, None)),
        [
            "compare",
            "captures",
            old,
            new,
            "--store",
            dir,
            "--highlight",
            out,
        ] => done(captures(old, new, dir, Some(out))),
        ["compare", "site", prefix, old, new, "--store", dir] => done(site(prefix, old, new, dir)),
        ["compare", "images", old, new] => done(images(old, new, None)),
        ["compare", "images", old, new, "--highlight", out] => done(images(old, new, Some(out))),
        ["cleanup", "preview", "--rules", f, "--store", dir] => done(cleanup::run(f, dir, false)),
        ["cleanup", "apply", "--rules", f, "--store", dir] => done(cleanup::run(f, dir, true)),
        [] => {
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn load(file: &str) -> Option<RuleSet> {
    match RuleSet::load(file) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("{file}: {e}");
            None
        }
    }
}

fn check(file: &str) -> ExitCode {
    let Some(set) = load(file) else {
        return ExitCode::FAILURE;
    };
    let f = set.file();
    println!(
        "{file}: {} rule(s), {} never-archive pattern(s), {} collection(s)",
        f.rules.len(),
        f.never_archive.len(),
        f.collections.len()
    );
    for (i, r) in set.rules() {
        let off = if r.enabled { "" } else { " (disabled)" };
        let coll = r
            .collection
            .as_deref()
            .map(|c| format!(" -> {c}"))
            .unwrap_or_default();
        println!("  {}. {}{coll}{off}", i.0 + 1, r.name);
    }
    ExitCode::SUCCESS
}

/// Every exchange in the store, as seen URLs.
fn seen_in(dir: &str) -> Result<Vec<Seen>, String> {
    let store = ferovault_store::Store::open(dir).map_err(|e| format!("{dir}: {e}"))?;
    let mut out = Vec::new();
    for c in store.captures().map_err(|e| e.to_string())? {
        let m = store.manifest(c.id).map_err(|e| e.to_string())?;
        for e in m.exchanges {
            let content_type = e
                .response_headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                .and_then(|h| std::str::from_utf8(h.value.as_bytes()).ok())
                .map(str::to_owned);
            let size = e
                .response_body
                .and_then(|h| store.open_blob(&h).ok())
                .map(|b| b.len());
            out.push(Seen {
                url: e.url,
                status: e.status,
                content_type,
                size,
            });
        }
    }
    Ok(out)
}

fn dry(file: &str, rule: &str, store: Option<&str>) -> ExitCode {
    let Some(set) = load(file) else {
        return ExitCode::FAILURE;
    };
    let seen = match store.map(seen_in).transpose() {
        Ok(s) => s.unwrap_or_default(),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let total = seen.len();
    let r = match dry_run(&set, rule, seen, None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{file}: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "rule {:?}: {} of {total} seen URL(s) covered, {} archived ({} bytes known)",
        r.rule,
        r.rows.len(),
        r.archived,
        r.archived_bytes
    );
    for row in &r.rows {
        let by = row.deciding_rule.as_deref().unwrap_or("never_archive");
        println!("  {}\t[{by}]\t{}", row.url, row.outcome);
    }
    ExitCode::SUCCESS
}

fn done(r: Result<(), String>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn open_store(dir: &str) -> Result<ferovault_store::Store, String> {
    ferovault_store::Store::open(dir).map_err(|e| format!("{dir}: {e}"))
}

fn write_png(out: &str, png: &[u8]) -> Result<(), String> {
    std::fs::write(out, png).map_err(|e| format!("{out}: {e}"))?;
    println!("highlighted: {out}");
    Ok(())
}

fn captures(old: &str, new: &str, dir: &str, out: Option<&str>) -> Result<(), String> {
    let id = |s: &str| {
        s.parse::<i64>()
            .map_err(|_| format!("{s:?}: not a capture id"))
    };
    let (old, new) = (id(old)?, id(new)?);
    let store = open_store(dir)?;
    let d = archive::compare_captures(&store, old, new, &archive::Options::default())
        .map_err(|e| e.to_string())?;
    print!("{d}");
    match (out, &d.highlighted) {
        (Some(out), Some(png)) => write_png(out, png),
        (Some(_), None) => {
            println!("no changed area to highlight");
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `FROM..TO` in RFC 3339, as milliseconds since the epoch.
fn period(s: &str) -> Result<std::ops::RangeInclusive<i64>, String> {
    let t = |p: &str| {
        time::OffsetDateTime::parse(p, &time::format_description::well_known::Rfc3339)
            .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as i64)
            .map_err(|e| format!("{p:?}: {e}"))
    };
    let (a, b) = s
        .split_once("..")
        .ok_or_else(|| format!("{s:?}: expected FROM..TO"))?;
    let (a, b) = (t(a)?, t(b)?);
    if a > b {
        return Err(format!("{s:?}: FROM is after TO"));
    }
    Ok(a..=b)
}

fn site(prefix: &str, old: &str, new: &str, dir: &str) -> Result<(), String> {
    let (old, new) = (period(old)?, period(new)?);
    let store = open_store(dir)?;
    let d = archive::compare_site_at(&store, prefix, old, new, &archive::Options::default())
        .map_err(|e| e.to_string())?;
    print!("{d}");
    Ok(())
}

fn images(old: &str, new: &str, out: Option<&str>) -> Result<(), String> {
    let read = |p: &str| -> Result<visual::Image, String> {
        let b = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
        visual::Image::from_png(&b).map_err(|e| format!("{p}: {e}"))
    };
    let (a, b) = (read(old)?, read(new)?);
    let d = visual::compare_images(&a, &b);
    print!("{d}");
    match out {
        Some(out) if !d.is_empty() => write_png(out, &visual::highlight(&b, &d).to_png()),
        Some(_) => {
            println!("no changed area to highlight");
            Ok(())
        }
        None => Ok(()),
    }
}
