// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 1e end to end, against local test sites:
//!
//! - a listed host is intercepted (the client sees a FeroVault leaf) and
//!   recorded, without cookies, authorization or password fields;
//! - an unlisted host is a raw tunnel (the client sees the site's own
//!   certificate) and nothing is recorded;
//! - an upstream certificate error is shown, not hidden;
//! - a slow event stream reaches the client chunk by chunk;
//! - a challenge page marks the capture failed, unless it was solved.
//!
//! Test sites use their own CA, which stands in for a public CA; the proxy
//! trusts only that CA upstream.

mod common;
use common::*;

// ---------------------------------------------------------------- tests

const PAGE: &str =
    "<!doctype html><title>Page</title><link rel=stylesheet href=/style.css><p>hello";

fn shop() -> Route {
    Arc::new(|r: &Req| match r.path.as_str() {
        "/page.html" => Resp::Full {
            status: 200,
            headers: vec![
                ("content-type", "text/html".into()),
                ("set-cookie", "sid=secret; HttpOnly".into()),
            ],
            body: PAGE.as_bytes().to_vec(),
        },
        "/style.css" => Resp::Full {
            status: 200,
            headers: vec![("content-type", "text/css".into())],
            body: b"p { color: red }".to_vec(),
        },
        "/login" | "/submit" => html("ok"),
        "/big" => Resp::Full {
            status: 200,
            headers: vec![("content-type", "application/octet-stream".into())],
            body: vec![9u8; 5000],
        },
        _ => Resp::Full {
            status: 404,
            headers: vec![],
            body: b"no".to_vec(),
        },
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn listed_host_is_intercepted_and_recorded() {
    let public = ca("public");
    let site = site(public.clone(), shop()).await;
    let s = setup(&public, |_| {}).await;
    let p = s.proxy.addr();
    let doc = [
        ("sec-fetch-dest", "document"),
        ("cookie", "PHPSESSID=abc; consent=1"),
        ("authorization", "Basic dXNlcjpwdw=="),
    ];
    // The client trusts only the interception CA: the handshake proves the
    // proxy decrypted this host.
    let g = get(
        p,
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/page.html",
        &doc,
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.status, 200);
    assert_eq!(g.body, PAGE.as_bytes());
    assert!(
        g.headers.contains_key("set-cookie"),
        "the browser still gets its cookie"
    );
    let referer = format!("https://localhost:{}/page.html", site.port);
    let css = [("sec-fetch-dest", "style"), ("referer", referer.as_str())];
    let g = get(
        p,
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/style.css",
        &css,
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.body, b"p { color: red }");
    // The site got the cookie and authorization: stripping is for storage.
    let seen = site.seen.lock().unwrap().clone();
    assert_eq!(
        seen[0].headers.get("cookie").unwrap(),
        "PHPSESSID=abc; consent=1"
    );
    assert!(seen[0].headers.contains_key("authorization"));

    s.proxy.flush(Duration::from_secs(5)).await;
    assert_eq!(s.proxy.captures_written(), 1);
    let caps = s.store.captures().unwrap();
    assert_eq!(caps.len(), 1);
    let m = s.store.manifest(caps[0].id).unwrap();
    assert_eq!(m.page_url, referer);
    assert!(m.private, "an Authorization header means logged in");
    assert_eq!(m.failed, None);
    assert_eq!(m.exchanges.len(), 2);
    let (page, style) = (&m.exchanges[0], &m.exchanges[1]);
    assert_eq!(page.url, referer);
    assert_eq!(
        style.url,
        format!("https://localhost:{}/style.css", site.port)
    );
    for e in &m.exchanges {
        for h in ["cookie", "authorization", "set-cookie"] {
            assert_eq!(header(e, h), None, "{h} stored");
        }
    }
    assert_eq!(
        s.store.get(&page.response_body.unwrap()).unwrap(),
        PAGE.as_bytes()
    );
    assert_eq!(header(page, "content-type"), Some(&b"text/html"[..]));
    s.proxy.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlisted_host_is_a_raw_tunnel() {
    let public = ca("public");
    let site = site(public.clone(), shop()).await;
    let s = setup(&public, |_| {}).await;
    // 127.0.0.1 matches no record pattern. Trusting only the site's own CA
    // works, so the client talked to the site itself.
    let g = get(
        s.proxy.addr(),
        "127.0.0.1",
        site.port,
        &public,
        "GET",
        "/page.html",
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.body, PAGE.as_bytes());
    // And the interception CA is not what the client sees.
    assert!(
        tunnel(s.proxy.addr(), "127.0.0.1", site.port, &s.interception)
            .await
            .is_err()
    );
    s.proxy.flush(Duration::from_secs(5)).await;
    assert!(s.store.captures().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn never_intercept_and_trackers_win() {
    let public = ca("public");
    let site = site(public.clone(), shop()).await;
    for which in ["never", "tracker"] {
        let s = setup(&public, |c| match which {
            "never" => {
                c.never_intercept = vec![
                    Pattern::parse("localhost").unwrap(),
                    Pattern::parse("localhost:*").unwrap(),
                ]
            }
            _ => c.trackers = Trackers::new(["localhost"]),
        })
        .await;
        let g = get(
            s.proxy.addr(),
            "localhost",
            site.port,
            &public,
            "GET",
            "/page.html",
            &[],
            b"",
        )
        .await
        .unwrap();
        assert_eq!(g.status, 200, "{which}");
        s.proxy.flush(Duration::from_secs(5)).await;
        assert!(s.store.captures().unwrap().is_empty(), "{which}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn excluded_urls_are_intercepted_but_not_recorded() {
    let public = ca("public");
    let site = site(public.clone(), shop()).await;
    let s = setup(&public, |c| {
        c.rules = rule_set(
            "[[rule]]\nname = \"shop\"\ninclude = [\"localhost:*\"]\nexclude = [\"**/login*\"]\n",
        )
    })
    .await;
    let g = get(
        s.proxy.addr(),
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/login",
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.body, b"ok");
    s.proxy.flush(Duration::from_secs(5)).await;
    assert!(s.store.captures().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn password_fields_are_not_stored() {
    let public = ca("public");
    let site = site(public.clone(), shop()).await;
    let s = setup(&public, |_| {}).await;
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let g = get(
        s.proxy.addr(),
        "localhost",
        site.port,
        &s.interception,
        "POST",
        "/submit",
        &form,
        b"user=jo&password=hunter2&keep=1",
    )
    .await
    .unwrap();
    assert_eq!(g.body, b"ok");
    // The site got the full form.
    assert_eq!(site.seen.lock().unwrap()[0].method, "POST");
    assert_eq!(
        site.seen.lock().unwrap()[0].body,
        b"user=jo&password=hunter2&keep=1"
    );
    s.proxy.flush(Duration::from_secs(5)).await;
    let caps = s.store.captures().unwrap();
    let m = s.store.manifest(caps[0].id).unwrap();
    let e = &m.exchanges[0];
    assert_eq!(e.method, "POST");
    assert_eq!(
        s.store.get(&e.request_body.unwrap()).unwrap(),
        b"user=jo&keep=1"
    );
    assert_eq!(e.body_note.as_deref(), Some("password fields removed"));
    assert!(m.private);
}

#[tokio::test(flavor = "multi_thread")]
async fn large_body_reaches_the_client_but_is_not_kept() {
    let public = ca("public");
    let site = site(public.clone(), shop()).await;
    let s = setup(&public, |c| c.max_body = 1000).await;
    let g = get(
        s.proxy.addr(),
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/big",
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.body, vec![9u8; 5000]);
    s.proxy.flush(Duration::from_secs(5)).await;
    let m = s.store.manifest(s.store.captures().unwrap()[0].id).unwrap();
    assert_eq!(m.exchanges[0].response_body, None);
    assert_eq!(
        m.exchanges[0].body_note.as_deref(),
        Some("response too large")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_certificate_error_is_shown() {
    let public = ca("public");
    // The site's certificate comes from a CA the proxy does not trust.
    let rogue = ca("rogue");
    let site = site(rogue, shop()).await;
    let s = setup(&public, |_| {}).await;
    let g = get(
        s.proxy.addr(),
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/page.html",
        &[],
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.status, 502);
    assert_eq!(
        g.headers.get("x-ferovault-error").map(String::as_str),
        Some("upstream-certificate")
    );
    let text = String::from_utf8_lossy(&g.body);
    assert!(text.contains("certificate was not accepted"), "{text}");
    assert!(
        text.to_ascii_lowercase().contains("unknownissuer") || text.contains("UnknownIssuer"),
        "{text}"
    );
    assert!(
        !text.contains("hello"),
        "the site's content must not be shown"
    );
    assert!(
        site.seen.lock().unwrap().is_empty(),
        "no request reached the site"
    );
    s.proxy.flush(Duration::from_secs(5)).await;
    assert!(s.store.captures().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_event_stream_is_not_buffered() {
    let public = ca("public");
    let gap = Duration::from_millis(400);
    let route: Route = Arc::new(move |_r: &Req| Resp::Stream {
        content_type: "text/event-stream",
        chunks: (1..=4)
            .map(|i| (gap, format!("data: {i}\n\n").into_bytes()))
            .collect(),
    });
    let site = site(public.clone(), route).await;
    let s = setup(&public, |_| {}).await;
    let mut tls = tunnel(s.proxy.addr(), "localhost", site.port, &s.interception)
        .await
        .unwrap();
    tls.write_all(format!("GET /events HTTP/1.1\r\nhost: localhost:{}\r\naccept: text/event-stream\r\nconnection: close\r\n\r\n", site.port).as_bytes())
        .await
        .unwrap();
    let start = Instant::now();
    let mut seen = Vec::new();
    let mut arrivals = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tls.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        seen.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&seen).into_owned();
        for i in 1..=4 {
            if arrivals.len() < i && text.contains(&format!("data: {i}\n")) {
                arrivals.push(start.elapsed());
            }
        }
    }
    assert_eq!(arrivals.len(), 4, "{}", String::from_utf8_lossy(&seen));
    // Each event arrives before the site has even sent the next one, so
    // nothing waits for the rest of the stream. (The timer starts after the
    // request is written, a little after the site's own clock.)
    for (i, t) in arrivals.iter().enumerate() {
        let sent = gap * (i as u32 + 1);
        assert!(
            *t < sent + gap,
            "event {} at {t:?}, sent at {sent:?}",
            i + 1
        );
    }
    s.proxy.flush(Duration::from_secs(5)).await;
    let m = s.store.manifest(s.store.captures().unwrap()[0].id).unwrap();
    let body = s.store.get(&m.exchanges[0].response_body.unwrap()).unwrap();
    assert_eq!(body, b"data: 1\n\ndata: 2\n\ndata: 3\n\ndata: 4\n\n");
}

const CHALLENGE: &str = "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>\
    <script src=\"/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1\"></script></body></html>";

#[tokio::test(flavor = "multi_thread")]
async fn challenge_page_marks_the_capture_failed() {
    let public = ca("public");
    let solved = Arc::new(Mutex::new(false));
    let sv = solved.clone();
    let route: Route = Arc::new(move |r: &Req| {
        let ok = *sv.lock().unwrap();
        match (r.path.as_str(), ok) {
            ("/blocked", _) | ("/solved", false) => Resp::Full {
                status: 403,
                headers: vec![("content-type", "text/html; charset=UTF-8".into())],
                body: CHALLENGE.as_bytes().to_vec(),
            },
            _ => html("<title>Real</title>real content"),
        }
    });
    let site = site(public.clone(), route).await;
    let s = setup(&public, |_| {}).await;
    let doc = [("sec-fetch-dest", "document")];
    let p = s.proxy.addr();
    let g = get(
        p,
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/blocked",
        &doc,
        b"",
    )
    .await
    .unwrap();
    assert_eq!(g.status, 403);
    // Second page: challenge first, then (after the "solve") the real page.
    get(
        p,
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/solved",
        &doc,
        b"",
    )
    .await
    .unwrap();
    *solved.lock().unwrap() = true;
    get(
        p,
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/solved",
        &doc,
        b"",
    )
    .await
    .unwrap();
    s.proxy.flush(Duration::from_secs(5)).await;
    let mut by_page = HashMap::new();
    for c in s.store.captures().unwrap() {
        let m = s.store.manifest(c.id).unwrap();
        by_page.insert(m.page_url.rsplit('/').next().unwrap().to_owned(), m);
    }
    assert_eq!(
        by_page["blocked"].failed.as_deref(),
        Some("Cloudflare challenge")
    );
    assert_eq!(by_page["solved"].failed, None);
    assert_eq!(
        by_page["solved"].exchanges.len(),
        2,
        "challenge and real page are one capture"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_pages_are_written_without_a_flush() {
    let public = ca("public");
    let site = site(public.clone(), shop()).await;
    let s = setup(&public, |c| c.page_idle = Duration::from_millis(200)).await;
    get(
        s.proxy.addr(),
        "localhost",
        site.port,
        &s.interception,
        "GET",
        "/style.css",
        &[],
        b"",
    )
    .await
    .unwrap();
    let start = Instant::now();
    while s.proxy.captures_written() == 0 && start.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(s.proxy.captures_written(), 1);
    assert_eq!(s.proxy.write_errors(), 0);
}
