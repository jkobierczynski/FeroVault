// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Comparisons on demand from the archive: two captures (all five steps)
//! and a whole site at two moments. Expected results are written by hand.

use std::io::Write;

use ferovault_compare::archive::{Options, SCREENSHOT, compare_captures, compare_site_at, site_at};
use ferovault_compare::visual::{Image, Rect};
use ferovault_store::{Attachment, CaptureId, Exchange, Header, Manifest, Store};

const WHITE: [u8; 4] = [255, 255, 255, 255];

struct Doc<'a> {
    url: &'a str,
    status: u16,
    headers: Vec<(&'a str, &'a str)>,
    body: Vec<u8>,
}

fn doc<'a>(url: &'a str, html: &str) -> Doc<'a> {
    Doc {
        url,
        status: 200,
        headers: vec![("content-type", "text/html")],
        body: html.as_bytes().to_vec(),
    }
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn add(
    store: &Store,
    page: &str,
    at: i64,
    docs: Vec<Doc<'_>>,
    shot: Option<&Image>,
    failed: bool,
) -> CaptureId {
    let mut b = store.batch();
    let mut m = Manifest::new(page, at);
    for d in docs {
        let h = b.put(&d.body).unwrap();
        m.exchanges.push(Exchange {
            started_at: at,
            method: "GET".into(),
            url: d.url.into(),
            request_headers: vec![],
            request_body: None,
            status: d.status,
            response_headers: d
                .headers
                .iter()
                .map(|(n, v)| Header::new(*n, v.as_bytes()))
                .collect(),
            response_body: Some(h),
            body_note: None,
        });
    }
    if let Some(i) = shot {
        let h = b.put(&i.to_png()).unwrap();
        m.attachments.push(Attachment {
            kind: SCREENSHOT.into(),
            hash: h,
        });
    }
    if failed {
        m.failed = Some("challenge page".into());
    }
    b.commit(&m).unwrap()
}

const OLD_A: &str = "<html><body><h1>Router</h1><p>Price 10 EUR</p></body></html>";
const NEW_A: &str =
    "<html><body><h1>Router</h1><p>Price 12 EUR</p><a href=/manual>Manual</a></body></html>";

/// A site at t=1000 and t=2000, plus a failed capture in between and a
/// page of another site.
fn archive(store: &Store) -> (CaptureId, CaptureId) {
    let old_shot = Image::filled(64, 40, WHITE);
    let mut new_shot = old_shot.clone();
    new_shot.fill(
        Rect {
            x: 10,
            y: 10,
            w: 10,
            h: 10,
        },
        [0, 0, 0, 255],
    );
    let home = "<html><body><p>Welcome</p></body></html>";
    let b = "<html><body><p>Docs</p></body></html>";
    add(
        store,
        "https://s.test/",
        1000,
        vec![doc("https://s.test/", home)],
        None,
        false,
    );
    let a1 = add(
        store,
        "https://s.test/a",
        1000,
        vec![Doc {
            url: "https://s.test/a",
            status: 200,
            headers: vec![("content-type", "text/html"), ("content-encoding", "gzip")],
            body: gzip(OLD_A.as_bytes()),
        }],
        Some(&old_shot),
        false,
    );
    add(
        store,
        "https://s.test/b",
        1000,
        vec![doc("https://s.test/b", b)],
        None,
        false,
    );
    add(
        store,
        "https://s.test/gone",
        1000,
        vec![doc("https://s.test/gone", "<p>old</p>")],
        None,
        false,
    );
    // Not a real version of /b: it must be passed over.
    add(
        store,
        "https://s.test/b",
        1500,
        vec![doc("https://s.test/b", "<p>Checking your browser</p>")],
        None,
        true,
    );
    add(
        store,
        "https://s.test/",
        2000,
        vec![doc("https://s.test/", home)],
        None,
        false,
    );
    let a2 = add(
        store,
        "https://s.test/a",
        2000,
        vec![doc("https://s.test/a", NEW_A)],
        Some(&new_shot),
        false,
    );
    add(
        store,
        "https://s.test/b",
        2000,
        vec![doc("https://s.test/b", b)],
        None,
        false,
    );
    // A new page behind a redirect recorded in the same capture.
    add(
        store,
        "https://s.test/new",
        2000,
        vec![
            Doc {
                url: "https://s.test/new",
                status: 301,
                headers: vec![("location", "/new/")],
                body: vec![],
            },
            doc("https://s.test/new/", "<p>New page</p>"),
        ],
        None,
        false,
    );
    add(
        store,
        "https://other.test/",
        2000,
        vec![doc("https://other.test/", "<p>Other</p>")],
        None,
        false,
    );
    (a1, a2)
}

#[test]
fn two_captures_all_steps() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let (a1, a2) = archive(&store);
    let d = compare_captures(&store, a1, a2, &Options::default()).unwrap();
    assert_eq!(
        d.to_string(),
        "changed 33.3% (3 of 9 words)\n\
         @ -\n- 10\n+ 12\n\
         @ -\n+ Manual\n\
         structure:\n\
         + link https://s.test/manual\n\
         - header content-encoding: gzip\n\
         visual 3.91% of 64x40 16x16+8+8\n"
    );
    let h = Image::from_png(d.highlighted.as_deref().unwrap()).unwrap();
    assert_eq!((h.width, h.height), (64, 40));
    // The same capture against itself: nothing at all.
    let same = compare_captures(&store, a2, a2, &Options::default()).unwrap();
    assert_eq!(
        same.to_string(),
        "unchanged (hash)\nvisual 0.00% of 64x40\n"
    );
    assert!(same.highlighted.is_none());
}

#[test]
fn a_whole_site_at_two_moments() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    archive(&store);
    // Two runs: up to 1000, and 1001 to 2000.
    let d = compare_site_at(
        &store,
        "https://s.test/",
        0..=1000,
        1001..=2000,
        &Options::default(),
    )
    .unwrap();
    assert_eq!(
        d.to_string(),
        "1 added, 1 removed, 1 changed, 2 unchanged\n\
         added https://s.test/new\n\
         removed https://s.test/gone\n\
         changed https://s.test/a 33.3%\n"
    );
    assert_eq!(d.unchanged, vec!["https://s.test/", "https://s.test/b"]);
    // The failed capture of /b at 1500 is no version of /b.
    assert!(
        site_at(&store, "https://s.test/", 1001..=1999)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        site_at(&store, "https://s.test/", 0..=1999).unwrap().len(),
        4
    );
}
