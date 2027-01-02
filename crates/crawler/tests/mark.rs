// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1h1: mark a page. The crawler fetches it and the files its HTML
//! names, with `<token> mark`; the proxy decrypts those hosts for these
//! connections only and records everything as one capture, with no rule.
//! The capture replays offline.

#[path = "../../proxy/tests/common/mod.rs"]
mod common;
use common::*;

use ferovault_crawler::mark::{MarkError, MarkOptions, mark};
use ferovault_crawler::{FetchConfig, FetchError, Fetcher, Purpose};
use url::Url;

const ALLOW: MarkOptions = MarkOptions {
    private_network: true,
};

fn file(ct: &'static str, body: &str) -> Resp {
    Resp::Full {
        status: 200,
        headers: vec![("content-type", ct.into())],
        body: body.as_bytes().to_vec(),
    }
}

/// A "CDN" on 127.0.0.1 and a page on localhost that uses it: two hosts.
async fn sites(public: &Arc<Authority>) -> (Site, Site) {
    let cdn = site(
        public.clone(),
        Arc::new(|r: &Req| match r.path.as_str() {
            "/s.css" => file("text/css", "body{color:red}"),
            "/a.js" => file("text/javascript", "let a = 1;"),
            _ => file("text/plain", "cdn"),
        }),
    )
    .await;
    let c = cdn.port;
    let page = site(
        public.clone(),
        Arc::new(move |r: &Req| match r.path.as_str() {
            "/" => html(&format!(
                "<html><head><link rel=stylesheet href=\"https://127.0.0.1:{c}/s.css\">\
                 <script src=\"https://127.0.0.1:{c}/a.js\"></script></head>\
                 <body><img src=\"/i.png\"><a href=\"/other\">other</a></body></html>"
            )),
            "/i.png" => file("image/png", "png"),
            _ => html("other"),
        }),
    )
    .await;
    (page, cdn)
}

fn fetcher(s: &Setup, token: &str) -> Fetcher {
    Fetcher::new(FetchConfig::new(
        s.proxy.addr(),
        s.interception.cert().der().clone(),
        token,
    ))
    .unwrap()
}

fn no_rules(c: &mut ProxyConfig) {
    c.rules = Arc::new(RuleSet::empty());
}

#[tokio::test]
async fn a_marked_page_and_its_files_on_other_hosts_are_recorded_without_a_rule() {
    let public = ca("public");
    let (page, cdn) = sites(&public).await;
    let s = setup(&public, no_rules).await;
    let f = fetcher(&s, s.proxy.crawler_token());
    let url = format!("https://localhost:{}/", page.port);

    // Control: without the mark no rule covers the host, so the proxy
    // tunnels it untouched and the crawler (which trusts only the
    // interception CA) cannot open it.
    let plain = Purpose {
        dest: "document",
        referer: None,
        record: true,
        keep: 1 << 20,
        cookie: None,
        extra: &[],
        attach: None,
        mark: false,
    };
    let e = f.get(&Url::parse(&url).unwrap(), plain).await.unwrap_err();
    assert!(matches!(e, FetchError::Tls(_)), "{e}");

    let r = mark(&f, &url, ALLOW).await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.files, 3, "{r:?}");
    assert!(r.failed.is_empty() && r.private.is_empty(), "{r:?}");
    s.proxy.flush(Duration::from_secs(5)).await;
    let caps = s.store.captures().unwrap();
    assert_eq!(caps.len(), 1, "one capture for the page and its files");
    assert_eq!(caps[0].page_url, url);
    let m = s.store.manifest(caps[0].id).unwrap();
    assert_eq!(m.rule, None);
    let mut urls: Vec<&str> = m.exchanges.iter().map(|e| e.url.as_str()).collect();
    urls.sort();
    let c = cdn.port;
    let p = page.port;
    let mut want = vec![
        format!("https://127.0.0.1:{c}/a.js"),
        format!("https://127.0.0.1:{c}/s.css"),
        format!("https://localhost:{p}/"),
        format!("https://localhost:{p}/i.png"),
    ];
    want.sort();
    assert_eq!(urls, want);
    assert!(
        s.store
            .find("GET", &format!("https://localhost:{p}/other"))
            .unwrap()
            .is_empty()
    );

    // The browser's own connections to these hosts are still tunnelled
    // untouched: a client that trusts only the site's CA gets through.
    tunnel(s.proxy.addr(), "localhost", p, &public)
        .await
        .unwrap();
    tunnel(s.proxy.addr(), "127.0.0.1", c, &public)
        .await
        .unwrap();

    // Offline, the page and its CDN file come from the archive.
    s.proxy.set_mode(Mode::Offline);
    let before = (
        page.seen.lock().unwrap().len(),
        cdn.seen.lock().unwrap().len(),
    );
    let g = get(
        s.proxy.addr(),
        "localhost",
        p,
        &s.interception,
        "GET",
        "/",
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.status, 200);
    assert!(String::from_utf8_lossy(&g.body).contains("s.css"));
    let g = get(
        s.proxy.addr(),
        "127.0.0.1",
        c,
        &s.interception,
        "GET",
        "/s.css",
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(
        (g.status, g.body.as_slice()),
        (200, &b"body{color:red}"[..])
    );
    let after = (
        page.seen.lock().unwrap().len(),
        cdn.seen.lock().unwrap().len(),
    );
    assert_eq!(before, after, "nothing reached the sites offline");
}

#[tokio::test]
async fn never_intercepted_hosts_stay_out_of_a_mark() {
    let public = ca("public");
    let (page, cdn) = sites(&public).await;
    let s = setup(&public, |c| {
        no_rules(c);
        // A host without a port matches only the default port.
        c.never_intercept = vec![Pattern::parse("127.0.0.1:*").unwrap()];
    })
    .await;
    let f = fetcher(&s, s.proxy.crawler_token());
    let url = format!("https://localhost:{}/", page.port);
    let r = mark(&f, &url, ALLOW).await.unwrap();
    assert_eq!(r.files, 1, "only the same-host image: {r:?}");
    assert_eq!(r.failed.len(), 2, "{r:?}");
    s.proxy.flush(Duration::from_secs(5)).await;
    let m = s.store.manifest(s.store.captures().unwrap()[0].id).unwrap();
    assert!(
        m.exchanges
            .iter()
            .all(|e| !e.url.contains(&format!(":{}/", cdn.port)))
    );
    assert_eq!(cdn.seen.lock().unwrap().len(), 0, "the CDN got nothing");
}

#[tokio::test]
async fn a_mark_needs_the_token_and_recording_mode() {
    let public = ca("public");
    let (page, _cdn) = sites(&public).await;
    let s = setup(&public, no_rules).await;
    let url = format!("https://localhost:{}/", page.port);
    // A wrong token: the CONNECT is not decrypted.
    let bad = fetcher(&s, &"0".repeat(32));
    match mark(&bad, &url, ALLOW).await {
        Err(MarkError::Fetch(FetchError::Tls(_))) => {}
        other => panic!("{other:?}"),
    }
    // Private addresses are refused unless allowed.
    let f = fetcher(&s, s.proxy.crawler_token());
    assert!(matches!(
        mark(&f, &url, MarkOptions::default()).await,
        Err(MarkError::Private(_))
    ));
    assert!(matches!(
        mark(&f, "ftp://x/", ALLOW).await,
        Err(MarkError::Url(_))
    ));
    s.proxy.flush(Duration::from_secs(5)).await;
    assert!(s.store.captures().unwrap().is_empty());
    assert_eq!(page.seen.lock().unwrap().len(), 0);
}
