// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2e "Done when": fixture pairs give the expected diffs.
//!
//! Each folder in `tests/fixtures` has `old.html`, `new.html`,
//! `expected.txt` (the verdict as `Verdict` displays it), and optionally
//! `ignore` (one selector per line) and `alert_at` (a percentage). Step 2
//! (hash) is the byte comparison here, as in the crawler.

use std::path::Path;

use ferovault_compare::{Step, Text, Verdict, compare_text};
use scraper::Selector;

fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.replace("\r\n", "\n"))
}

fn verdict(dir: &Path) -> Verdict {
    let old = read(&dir.join("old.html")).unwrap();
    let new = read(&dir.join("new.html")).unwrap();
    if old == new {
        return Verdict::Unchanged(Step::Hash);
    }
    let ignore: Vec<Selector> = read(&dir.join("ignore"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| Selector::parse(l.trim()).unwrap())
        .collect();
    let alert = read(&dir.join("alert_at")).map(|a| a.trim().parse::<f64>().unwrap() / 100.0);
    compare_text(
        &Text::from_html(&old, &ignore),
        &Text::from_html(&new, &ignore),
        alert,
    )
}

#[test]
fn fixture_pairs_give_the_expected_diffs() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut dirs: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    assert!(dirs.len() >= 10, "{dirs:?}");
    let mut failed = Vec::new();
    for d in &dirs {
        let got = verdict(d).to_string();
        let want = read(&d.join("expected.txt")).unwrap();
        if got != want {
            failed.push(format!(
                "{}:\n--- want\n{want}--- got\n{got}",
                d.file_name().unwrap().to_string_lossy()
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
