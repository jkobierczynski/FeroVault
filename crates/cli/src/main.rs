// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The FeroVault command-line tool.
//!
//! ```text
//! ferovault --version
//! ferovault rules check FILE
//! ferovault rules dry-run FILE RULE [--store DIR]
//! ```
//!
//! `rules dry-run` lists the URLs already in the store (opened read-only
//! by path; the server must not hold it) that the rule covers, with the
//! rule that decides each one. The sample crawl comes with the crawler.

use std::process::ExitCode;

use ferovault_rules::{RuleSet, Seen, dry_run};

const NAME: &str = "ferovault";

const USAGE: &str = "usage:
  ferovault --version
  ferovault rules check FILE
  ferovault rules dry-run FILE RULE [--store DIR]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["--version" | "-V"] => {
            println!("{NAME} {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["rules", "check", file] => check(file),
        ["rules", "dry-run", file, rule] => dry(file, rule, None),
        ["rules", "dry-run", file, rule, "--store", dir] => dry(file, rule, Some(dir)),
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
