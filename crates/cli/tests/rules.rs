// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! `ferovault rules check` and `ferovault rules dry-run` against a store.

use std::process::Command;

use ferovault_store::{Exchange, Header, Manifest, Store};

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ferovault"))
        .args(args)
        .output()
        .expect("run binary");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const RULES: &str = r#"
never_archive = ["**/logout*"]

[[rule]]
name = "front"
include = ["https://news.example/"]

[[rule]]
name = "news"
collection = "papers"
include = ["https://news.example/**"]
exclude = ["**?*sort=*"]
[rule.criteria]
status = [200]
"#;

#[test]
fn check_lists_rules_or_problems() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("rules.toml");
    std::fs::write(&good, RULES).unwrap();
    let (code, out, _) = run(&["rules", "check", good.to_str().unwrap()]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("2 rule(s), 1 never-archive pattern(s)"),
        "{out}"
    );
    assert!(out.contains("2. news -> papers"), "{out}");
    let bad = dir.path().join("bad.toml");
    std::fs::write(
        &bad,
        "[[rule]]\nname = \"x\"\ninclude = []\n[rule.criteria]\nstatus = [42]\n",
    )
    .unwrap();
    let (code, _, err) = run(&["rules", "check", bad.to_str().unwrap()]);
    assert_eq!(code, Some(1));
    assert!(
        err.contains("2 problem(s)") && err.contains("criteria.status[0]"),
        "{err}"
    );
}

#[test]
fn dry_run_reads_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules.toml");
    std::fs::write(&rules, RULES).unwrap();
    let root = dir.path().join("store");
    {
        let store = Store::open(&root).unwrap();
        let mut b = store.batch();
        let mut m = Manifest::new("https://news.example/", 1);
        for (url, status) in [
            ("https://news.example/", 200),
            ("https://news.example/a", 200),
            ("https://news.example/b?sort=new", 200),
            ("https://news.example/gone", 404),
            ("https://news.example/logout", 200),
            ("https://weather.example/", 200),
        ] {
            let h = b.put(url.as_bytes()).unwrap();
            m.exchanges.push(Exchange {
                started_at: 1,
                method: "GET".into(),
                url: url.into(),
                request_headers: vec![],
                request_body: None,
                status,
                response_headers: vec![Header::new("content-type", b"text/html")],
                response_body: Some(h),
                body_note: None,
            });
        }
        b.commit(&m).unwrap();
    }
    let (code, out, err) = run(&[
        "rules",
        "dry-run",
        rules.to_str().unwrap(),
        "news",
        "--store",
        root.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines[0], "rule \"news\": 5 of 6 seen URL(s) covered, 1 archived (22 bytes known)",
        "{out}"
    );
    let want = [
        "https://news.example/\t[front]\tarchived by a higher rule",
        "https://news.example/a\t[news]\tarchived",
        "https://news.example/b?sort=new\t[news]\texcluded by \"**?*sort=*\"",
        "https://news.example/gone\t[news]\tnot kept (status): status 404 is not in [200]",
        "https://news.example/logout\t[never_archive]\tnever archived (\"**/logout*\")",
    ];
    for (got, want) in lines[1..].iter().zip(want) {
        assert_eq!(got.trim(), want);
    }
    assert_eq!(lines.len(), 6, "{out}");
    let (code, _, err) = run(&["rules", "dry-run", rules.to_str().unwrap(), "nope"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("no rule named"), "{err}");
}
