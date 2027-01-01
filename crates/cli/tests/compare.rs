// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! `ferovault compare`: captures, a site in two periods, and images.

use std::process::Command;

use ferovault_compare::visual::{Image, Rect};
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

/// 2026-01-01T00:00:00Z and the next day, in ms.
const DAY1: i64 = 1_767_225_600_000;
const DAY2: i64 = DAY1 + 86_400_000;

fn add(store: &Store, url: &str, at: i64, html: &str) -> i64 {
    let mut b = store.batch();
    let mut m = Manifest::new(url, at);
    let h = b.put(html.as_bytes()).unwrap();
    m.exchanges.push(Exchange {
        started_at: at,
        method: "GET".into(),
        url: url.into(),
        request_headers: vec![],
        request_body: None,
        status: 200,
        response_headers: vec![Header::new("content-type", b"text/html")],
        response_body: Some(h),
        body_note: None,
    });
    b.commit(&m).unwrap()
}

#[test]
fn captures_and_site() {
    let dir = tempfile::tempdir().unwrap();
    let s = dir.path().to_str().unwrap();
    let (a, b) = {
        let store = Store::open(dir.path()).unwrap();
        add(&store, "https://s.test/", DAY1, "<h1>Shop</h1><p>Open</p>");
        let a = add(&store, "https://s.test/x", DAY1, "<p>Sold out</p>");
        add(&store, "https://s.test/", DAY2, "<h1>Shop</h1><p>Open</p>");
        let b = add(&store, "https://s.test/x", DAY2, "<p>In stock</p>");
        add(&store, "https://s.test/y", DAY2, "<p>New</p>");
        (a, b)
    };
    let (code, out, err) = run(&[
        "compare",
        "captures",
        &a.to_string(),
        &b.to_string(),
        "--store",
        s,
    ]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "changed 100.0% (4 of 4 words)\n@ -\n- Sold out\n+ In stock\n"
    );
    let (code, out, err) = run(&[
        "compare",
        "site",
        "https://s.test/",
        "2026-01-01T00:00:00Z..2026-01-01T23:59:59Z",
        "2026-01-02T00:00:00Z..2026-01-02T23:59:59Z",
        "--store",
        s,
    ]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        "1 added, 0 removed, 1 changed, 1 unchanged\nadded https://s.test/y\nchanged https://s.test/x 100.0%\n"
    );
    let (code, _, err) = run(&[
        "compare",
        "site",
        "https://s.test/",
        "2026-01-02..x",
        "a..b",
        "--store",
        s,
    ]);
    assert_eq!(code, Some(1));
    assert!(err.contains("2026-01-02"), "{err}");
}

#[test]
fn images() {
    let dir = tempfile::tempdir().unwrap();
    let p = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
    let a = Image::filled(40, 24, [255, 255, 255, 255]);
    let mut b = a.clone();
    b.fill(
        Rect {
            x: 0,
            y: 0,
            w: 4,
            h: 4,
        },
        [0, 0, 0, 255],
    );
    std::fs::write(p("a.png"), a.to_png()).unwrap();
    std::fs::write(p("b.png"), b.to_png()).unwrap();
    let (code, out, err) = run(&[
        "compare",
        "images",
        &p("a.png"),
        &p("b.png"),
        "--highlight",
        &p("h.png"),
    ]);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        out,
        format!(
            "visual 1.67% of 40x24 8x8+0+0\nhighlighted: {}\n",
            p("h.png")
        )
    );
    let h = Image::from_png(&std::fs::read(p("h.png")).unwrap()).unwrap();
    assert_eq!((h.width, h.height), (40, 24));
    let (code, out, _) = run(&["compare", "images", &p("a.png"), &p("a.png")]);
    assert_eq!((code, out.as_str()), (Some(0), "visual 0.00% of 40x24\n"));
}
