// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! `ferovault cleanup`: the preview lists what apply then removes.

use std::process::Command;

use ferovault_store::{Exchange, Manifest, Store};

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

fn add(store: &Store, at: i64, html: &str) -> i64 {
    let mut b = store.batch();
    let url = "https://news.example/";
    let mut m = Manifest::new(url, at);
    m.rule = Some("news".into());
    let h = b.put(html.as_bytes()).unwrap();
    m.exchanges.push(Exchange {
        started_at: at,
        method: "GET".into(),
        url: url.into(),
        request_headers: vec![],
        request_body: None,
        status: 200,
        response_headers: vec![],
        response_body: Some(h),
        body_note: None,
    });
    b.commit(&m).unwrap()
}

#[test]
fn preview_then_apply() {
    let dir = tempfile::tempdir().unwrap();
    let store_dir = dir.path().join("store");
    let ids: Vec<i64> = {
        let s = Store::open(&store_dir).unwrap();
        (1..=3)
            .map(|d| add(&s, d * 86_400_000, &format!("<p>Edition {d}</p>")))
            .collect()
    };
    let rules = dir.path().join("rules.toml");
    std::fs::write(
        &rules,
        "[[rule]]\nname = \"news\"\ninclude = [\"news.example\"]\n[rule.retain]\nkeep = \"last\"\nlast = 1\n",
    )
    .unwrap();
    let (r, s) = (rules.to_str().unwrap(), store_dir.to_str().unwrap());
    let (code, out, err) = run(&["cleanup", "preview", "--rules", r, "--store", s]);
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("remove ")).collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(
        lines[0].starts_with(&format!("remove {} (retention, frees ", ids[0])),
        "{out}"
    );
    assert!(
        lines[1].starts_with(&format!("remove {} (retention, frees ", ids[1])),
        "{out}"
    );
    // A preview changes nothing.
    assert_eq!(
        Store::open(&store_dir).unwrap().captures().unwrap().len(),
        3
    );

    let (code, out, err) = run(&["cleanup", "apply", "--rules", r, "--store", s]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("removed 2 capture(s)"), "{out}");
    let left: Vec<i64> = Store::open(&store_dir)
        .unwrap()
        .captures()
        .unwrap()
        .iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(left, [ids[2]]);
    let (_, out, _) = run(&["cleanup", "preview", "--rules", r, "--store", s]);
    assert!(out.contains("0 capture(s), 0 bytes"), "{out}");
}
