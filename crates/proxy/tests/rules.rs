// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2a in the proxy: the rules decide what is recorded, and the
//! deciding rule's criteria decide what is kept.

mod common;
use common::*;

const RULES: &str = r#"
[[rule]]
name = "firmware pages"
collection = "security"
include = ["localhost:*/fw/**"]
exclude = ["**/fw/private/**"]
[rule.criteria]
content_type = ["text/html"]
text_any = ["firmware"]
max_size = "2KB"

[[rule]]
name = "everything else"
include = ["localhost:*"]
"#;

fn route() -> Route {
    Arc::new(|r: &Req| {
        let (ct, body): (&str, Vec<u8>) = match r.path.as_str() {
            "/fw/new.html" => (
                "text/html",
                b"<html><body>New firmware 2.1</body></html>".to_vec(),
            ),
            "/fw/news.html" => (
                "text/html",
                b"<html><body>Our team grew</body></html>".to_vec(),
            ),
            "/fw/style.css" => ("text/css", b"body{}".to_vec()),
            "/fw/big.png" => ("image/png", vec![7u8; 5000]),
            "/fw/data.json" => ("application/json", b"{}".to_vec()),
            "/fw/private/x.html" => ("text/html", b"<p>firmware</p>".to_vec()),
            _ => ("text/plain", b"other".to_vec()),
        };
        Resp::Full {
            status: 200,
            headers: vec![("content-type", ct.into())],
            body,
        }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn criteria_decide_what_is_kept() {
    let public = ca("public");
    let site = site(public.clone(), route()).await;
    let s = setup(&public, |c| c.rules = rule_set(RULES)).await;
    let page = |p: &str| format!("https://localhost:{}{p}", site.port);
    let get = |path: &'static str, extra: Vec<(&'static str, String)>| {
        let (proxy, root) = (s.proxy.addr(), s.interception.clone());
        let port = site.port;
        async move {
            let h: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let g = get(proxy, "localhost", port, &root, "GET", path, &h, b"")
                .await
                .unwrap();
            assert_eq!(g.status, 200, "{path}");
        }
    };
    let doc = || vec![("sec-fetch-dest", "document".to_owned())];
    let sub =
        |dest: &str, from: &str| vec![("sec-fetch-dest", dest.to_owned()), ("referer", page(from))];
    // A page with "firmware", its style sheet and a large image.
    get("/fw/new.html", doc()).await;
    get("/fw/style.css", sub("style", "/fw/new.html")).await;
    get("/fw/big.png", sub("image", "/fw/new.html")).await;
    // A page without the word, with its style sheet.
    get("/fw/news.html", doc()).await;
    get("/fw/style.css", sub("style", "/fw/news.html")).await;
    // JSON fetched on its own: content_type applies to it.
    get(
        "/fw/data.json",
        vec![("sec-fetch-dest", "empty".to_owned())],
    )
    .await;
    // Excluded by the first rule: the second is not asked.
    get("/fw/private/x.html", doc()).await;
    // Decided by the second rule.
    get("/other.txt", vec![]).await;
    s.proxy.flush(Duration::from_secs(5)).await;

    let mut caps = HashMap::new();
    for c in s.store.captures().unwrap() {
        let m = s.store.manifest(c.id).unwrap();
        caps.insert(m.page_url.clone(), m);
    }
    let mut urls: Vec<&String> = caps.keys().collect();
    urls.sort();
    assert_eq!(
        urls,
        vec![&page("/fw/new.html"), &page("/other.txt")],
        "only the firmware page and the other file are kept"
    );
    let m = &caps[&page("/fw/new.html")];
    assert_eq!(m.rule.as_deref(), Some("firmware pages"));
    assert_eq!(m.collection.as_deref(), Some("security"));
    let by_url: HashMap<String, &ferovault_store::Exchange> =
        m.exchanges.iter().map(|e| (e.url.clone(), e)).collect();
    assert_eq!(by_url.len(), 3, "{:?}", by_url.keys());
    // The style sheet is kept although the rule lists only text/html.
    assert!(by_url[&page("/fw/style.css")].response_body.is_some());
    // The image is above max_size: kept without its body, with a note.
    let png = by_url[&page("/fw/big.png")];
    assert!(png.response_body.is_none());
    assert!(
        png.body_note.as_deref().unwrap_or("").contains("max_size"),
        "{:?}",
        png.body_note
    );
    let other = &caps[&page("/other.txt")];
    assert_eq!(other.rule.as_deref(), Some("everything else"));
    assert_eq!(other.collection, None);
    // news.html (no "firmware") and data.json (not text/html) were rejected;
    // the private page was never recorded.
    assert_eq!(s.proxy.captures_rejected(), 2);
}
