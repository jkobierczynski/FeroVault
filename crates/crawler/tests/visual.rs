// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2f in the crawler. "Done when": a visual diff on fixed-size
//! screenshots. Two runs of a page whose price changes give one highlighted
//! box, inside the price, on screenshots of the same size; the same page
//! loaded twice gives no box at all.
//!
//! Runs when `$CHROME` names a binary or `FEROVAULT_CHROMIUM=1` (see
//! tests/chromium.rs).

#[path = "../../proxy/tests/common/mod.rs"]
mod common;
use common::*;

use ferovault_compare::archive::{Options, SCREENSHOT, compare_captures};
use ferovault_compare::visual::{Image, Rect, compare_images};
use ferovault_crawler::{
    Browser, ChangeRecord, ChromiumConfig, Crawler, FetchConfig, Fetcher, LoadOptions, Report,
    SHOT_WIDTH, spki_pin,
};
use tokio::sync::watch;

fn chrome() -> Option<std::path::PathBuf> {
    let required = std::env::var_os("FEROVAULT_CHROMIUM").is_some();
    if std::env::var_os("CHROME").is_none() && !required {
        eprintln!("set CHROME or FEROVAULT_CHROMIUM=1 to run the Chromium tests: skipping");
        return None;
    }
    match ChromiumConfig::find() {
        Some(p) => Some(p),
        None if required => panic!("FEROVAULT_CHROMIUM is set but no Chromium was found"),
        None => None,
    }
}

const STYLE: &str = "<style>body{margin:0;font:20px sans-serif;background:#fff;color:#000}\
    .at{position:absolute;left:100px}</style>";

fn route() -> Route {
    let shop = Arc::new(AtomicUsize::new(0));
    Arc::new(move |r: &Req| match r.path.as_str() {
        "/robots.txt" => Resp::Full {
            status: 404,
            headers: vec![],
            body: vec![],
        },
        // The price changes on the second visit, and a script is added
        // (a structure change that draws nothing).
        "/shop" => {
            let n = shop.fetch_add(1, Ordering::SeqCst);
            let (price, script) = if n == 0 {
                ("10", "")
            } else {
                ("12", "<script src=/track.js></script>")
            };
            html(&format!(
                "<html><head>{STYLE}{script}</head><body>\
                 <h1 class=at style='top:100px;margin:0'>Router X1</h1>\
                 <div id=price class=at style='top:300px;width:200px;height:40px'>Price {price} EUR</div>\
                 <a class=at style='top:600px' href=/manual>Manual</a></body></html>"
            ))
        }
        "/manual" => html(&format!(
            "<html><head>{STYLE}</head><body><p class=at style='top:50px'>Read me.</p></body></html>"
        )),
        // Taller than the window: the screenshot covers the whole page.
        "/tall" => html(&format!(
            "<html><head>{STYLE}</head><body><div style='height:3000px'>\
             <p class=at style='top:2900px'>The end.</p></div></body></html>"
        )),
        _ => Resp::Full {
            status: 404,
            headers: vec![("content-type", "text/html".into())],
            body: b"nf".to_vec(),
        },
    })
}

/// Width and height of a picture.
type Size = (u32, u32);

struct World {
    s: Setup,
    site: Site,
    rules: Arc<RuleSet>,
}

async fn world(compare: &str) -> World {
    world_with("", compare).await
}

async fn world_with(crawl: &str, compare: &str) -> World {
    let public = ca("public");
    let site = site(public.clone(), route()).await;
    let rules = rule_set(&format!(
        r#"
[[rule]]
name = "site"
include = ["https://localhost:{p}/**"]
[rule.crawl]
engine = "chromium"
start = ["https://localhost:{p}/shop"]
depth = 1
rate = "20/s"
private_network = true
{crawl}
[rule.compare]
{compare}
"#,
        p = site.port
    ));
    let r = rules.clone();
    let s = setup(&public, move |c| c.rules = r).await;
    World { s, site, rules }
}

impl World {
    fn chromium(&self, chrome: std::path::PathBuf) -> ChromiumConfig {
        let pin = spki_pin(&self.s.leaves.get("localhost").unwrap().chain[0]).unwrap();
        let mut cc = ChromiumConfig::new(chrome, vec![pin]);
        cc.sandbox = !cfg!(target_os = "linux");
        cc
    }

    fn crawler(&self, chrome: std::path::PathBuf) -> Crawler {
        let cfg = FetchConfig::new(
            self.s.proxy.addr(),
            self.s.interception.cert().der().clone(),
            self.s.proxy.crawler_token(),
        );
        Crawler::open(self.s._dir.path().join("crawl.db"), cfg, self.rules.clone())
            .unwrap()
            .with_chromium(self.chromium(chrome))
    }

    async fn run(&self, c: &Crawler) -> (Report, Vec<ChangeRecord>) {
        let job = c.start("site").unwrap();
        let (tx, rx) = watch::channel(false);
        let r = c.run(job, rx).await.unwrap();
        drop(tx);
        for (u, n) in c.notes(job, "failed").unwrap() {
            println!("failed: {u}: {n}");
        }
        self.s.proxy.flush(Duration::from_secs(5)).await;
        (r, c.changes(job).unwrap())
    }

    fn url(&self, p: &str) -> String {
        format!("https://localhost:{}{p}", self.site.port)
    }

    /// Captures of a page, oldest first, with their screenshot sizes.
    fn captures(&self, p: &str) -> Vec<(i64, Option<Size>)> {
        let mut out: Vec<(i64, i64, Option<Size>)> = Vec::new();
        for c in self.s.store.captures().unwrap() {
            let m = self.s.store.manifest(c.id).unwrap();
            if m.page_url != self.url(p) {
                continue;
            }
            let shot = m
                .attachments
                .iter()
                .find(|a| a.kind == SCREENSHOT)
                .map(|a| {
                    let i = Image::from_png(&self.s.store.get(&a.hash).unwrap()).unwrap();
                    (i.width, i.height)
                });
            out.push((c.captured_at, c.id, shot));
        }
        out.sort();
        out.into_iter().map(|(_, id, s)| (id, s)).collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_price_is_one_highlighted_box() {
    let Some(chrome) = chrome() else { return };
    let w = world("visual = true\nstructure = true").await;
    let c = w.crawler(chrome);
    let (r, ch) = w.run(&c).await;
    assert_eq!((r.pages, r.failed, r.changed), (2, 0, 2), "{r:?}");
    assert!(ch.is_empty());

    let (r, ch) = w.run(&c).await;
    assert_eq!((r.changed, r.unchanged), (1, 1), "{r:?}");
    assert_eq!((r.visual_changes, r.structure_changes), (1, 1), "{r:?}");
    assert_eq!(ch.len(), 1);
    let shop = &ch[0];
    assert_eq!(shop.url, w.url("/shop"));
    assert!(shop.diff.contains("- 10\n+ 12\n"), "{}", shop.diff);
    assert_eq!(
        shop.structure.as_deref(),
        Some(format!("+ script {}\n", w.url("/track.js")).as_str())
    );
    let png = shop.highlight.as_deref().expect("highlighted screenshot");
    if let Some(dir) = option_env!("CARGO_TARGET_TMPDIR") {
        let _ = std::fs::write(std::path::Path::new(dir).join("visual-highlight.png"), png);
    }
    let img = Image::from_png(png).unwrap();
    // Fixed size: the window width, and the window height for a short page.
    assert_eq!((img.width, img.height), (SHOT_WIDTH, 800));
    let visual = shop.visual.as_deref().unwrap();
    println!("{visual}");
    // One box, inside the price element (100,300 200x40) rounded out to
    // the 8-pixel cells.
    let boxes: Vec<&str> = visual.split_whitespace().skip(4).collect();
    assert_eq!(boxes.len(), 1, "{visual}");
    let (size, pos) = boxes[0].split_once('+').unwrap();
    let (bw, bh) = size.split_once('x').unwrap();
    let (bx, by) = pos.split_once('+').unwrap();
    let b = Rect {
        x: bx.parse().unwrap(),
        y: by.parse().unwrap(),
        w: bw.parse().unwrap(),
        h: bh.parse().unwrap(),
    };
    let price = Rect {
        x: 96,
        y: 296,
        w: 208,
        h: 48,
    };
    assert!(price.contains(&b), "{b} not inside {price}");
}

/// The same page loaded twice gives pictures of the same size and no
/// changed area; a page taller than the window is taken whole.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_page_twice_gives_no_box() {
    let Some(chrome) = chrome() else { return };
    let w = world("").await;
    let b = Browser::start(
        &w.chromium(chrome),
        w.s.proxy.addr(),
        w.s.proxy.crawler_token(),
    )
    .await
    .unwrap();
    let o = LoadOptions {
        screenshot: true,
        ..LoadOptions::default()
    };
    let mut shots = Vec::new();
    for p in ["/manual", "/manual", "/tall"] {
        let l = b.load(&w.url(p), o).await.unwrap();
        shots.push(Image::from_png(&l.screenshot.unwrap()).unwrap());
    }
    b.close().await;
    assert_eq!((shots[0].width, shots[0].height), (SHOT_WIDTH, 800));
    let d = compare_images(&shots[0], &shots[1]);
    assert!(d.is_empty(), "{d}");
    assert_eq!(d.changed_pixels, 0);
    assert_eq!((shots[2].width, shots[2].height), (SHOT_WIDTH, 3000));
}

/// Control: without `visual` and `structure` the same change is found by
/// its text only: no screenshot, no structure.
#[tokio::test(flavor = "multi_thread")]
async fn control_without_visual_and_structure() {
    let Some(chrome) = chrome() else { return };
    let w = world("").await;
    let c = w.crawler(chrome);
    w.run(&c).await;
    let (r, ch) = w.run(&c).await;
    assert_eq!(
        (r.changed, r.visual_changes, r.structure_changes),
        (1, 0, 0)
    );
    assert_eq!(ch.len(), 1);
    assert!(ch[0].diff.contains("- 10\n+ 12\n"));
    assert_eq!(
        (&ch[0].visual, &ch[0].structure, &ch[0].highlight),
        (&None, &None, &None)
    ); // Screenshots are not archived unless asked.
    assert_eq!(r.screenshots_archived, 0);
    let shop = w.captures("/shop");
    assert_eq!(shop.len(), 2);
    assert!(shop.iter().all(|(_, s)| s.is_none()), "{shop:?}");
}

/// `screenshots = true`: each capture gets its screenshot, so any two
/// captures can be compared visually later, from the archive alone.
#[tokio::test(flavor = "multi_thread")]
async fn screenshots_go_into_the_archive_when_asked() {
    let Some(chrome) = chrome() else { return };
    let w = world_with("screenshots = true", "").await;
    let c = w.crawler(chrome);
    let (r1, _) = w.run(&c).await;
    let (r2, _) = w.run(&c).await;
    assert_eq!(
        (r1.screenshots_archived, r1.screenshots_lost),
        (2, 0),
        "{r1:?}"
    );
    assert_eq!(
        (r2.screenshots_archived, r2.screenshots_lost),
        (2, 0),
        "{r2:?}"
    );
    let shop = w.captures("/shop");
    assert_eq!(shop.len(), 2);
    assert!(
        shop.iter().all(|(_, s)| *s == Some((SHOT_WIDTH, 800))),
        "{shop:?}"
    );
    let d = compare_captures(&w.s.store, shop[0].0, shop[1].0, &Options::default()).unwrap();
    let v = d.visual.expect("both have screenshots");
    assert_eq!(v.boxes.len(), 1, "{v}");
    assert!(
        Rect {
            x: 96,
            y: 296,
            w: 208,
            h: 48
        }
        .contains(&v.boxes[0]),
        "{v}"
    );
}

/// Only the crawler can attach: the same PUT with a wrong token is an
/// ordinary request, sent to the site, and nothing is attached.
#[tokio::test(flavor = "multi_thread")]
async fn attaching_needs_the_crawler_token() {
    let w = world("").await;
    let png = Image::filled(8, 8, [0, 0, 0, 255]).to_png();
    let fetcher = |token: &str| {
        Fetcher::new(FetchConfig::new(
            w.s.proxy.addr(),
            w.s.interception.cert().der().clone(),
            token,
        ))
        .unwrap()
    };
    let right = fetcher(w.s.proxy.crawler_token());
    let wrong = fetcher("not-the-token");
    let url = url::Url::parse(&w.url("/manual")).unwrap();
    // No capture of the page is open yet.
    assert_eq!(right.attach(&url, "screenshot", &png).await.unwrap(), 409);
    // Open one (an ordinary page load), then attach.
    let p = ferovault_crawler::Purpose {
        dest: "document",
        referer: None,
        record: true,
        keep: 1 << 20,
        cookie: None,
        extra: &[],
        attach: None,
        mark: false,
    };
    assert_eq!(right.get(&url, p).await.unwrap().status, 200);
    // The test site answers every method with the page.
    let wrong_status = wrong.attach(&url, "screenshot", &png).await.unwrap();
    assert_eq!(wrong_status, 200, "a wrong token goes to the site");
    let kind_status = right.attach(&url, "other-kind", &png).await.unwrap();
    assert_eq!(kind_status, 200, "an unknown kind goes to the site");
    assert_eq!(right.attach(&url, "screenshot", &png).await.unwrap(), 204);
    w.s.proxy.flush(Duration::from_secs(5)).await;
    let shots: Vec<_> = w
        .captures("/manual")
        .into_iter()
        .filter_map(|(_, s)| s)
        .collect();
    assert_eq!(shots, vec![(8, 8)], "only the crawler's attach is kept");
}
