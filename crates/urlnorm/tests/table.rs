// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Table-driven tests for normalisation and patterns.

use ferovault_urlnorm::{Error, ParamLists, Pattern, canonical};

#[test]
fn canonical_form() {
    let cases = [
        // Scheme and host case, default port, fragment.
        ("HTTPS://Example.COM:443/a#frag", "https://example.com/a"),
        ("http://example.com:80", "http://example.com/"),
        ("http://example.com:8080/", "http://example.com:8080/"),
        ("wss://example.com:443/live", "wss://example.com/live"),
        // Trailing dot on the host, credentials.
        ("https://example.com./x", "https://example.com/x"),
        ("https://example.com../x", "https://example.com/x"),
        ("https://user:pw@example.com/", "https://example.com/"),
        // IDN to punycode.
        ("https://bücher.example/", "https://xn--bcher-kva.example/"),
        // Dot segments, including encoded ones.
        ("https://example.com/a/./b/../c", "https://example.com/a/c"),
        ("https://example.com/a/%2e%2E/c", "https://example.com/c"),
        // Escapes: unreserved decoded, others upper case, reserved kept.
        (
            "https://example.com/%7euser/%41",
            "https://example.com/~user/A",
        ),
        (
            "https://example.com/a%2fb%3f",
            "https://example.com/a%2Fb%3F",
        ),
        (
            "https://example.com/caf%c3%a9",
            "https://example.com/caf%C3%A9",
        ),
        ("https://example.com/café", "https://example.com/caf%C3%A9"),
        ("https://example.com/a b", "https://example.com/a%20b"),
        // A `%` that starts no escape.
        ("https://example.com/100%", "https://example.com/100%25"),
        ("https://example.com/%3%30", "https://example.com/%2530"),
        // Query order is kept; escapes are normalised there too.
        (
            "https://example.com/?b=2&a=%7e",
            "https://example.com/?b=2&a=~",
        ),
        ("https://example.com/?", "https://example.com/?"),
        // IP addresses.
        ("http://[::1]:8080/", "http://[::1]:8080/"),
        ("http://0x7f.1/", "http://127.0.0.1/"),
    ];
    for (input, want) in cases {
        let got = canonical(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(got.as_str(), want, "{input}");
        assert_eq!(
            canonical(got.as_str()).unwrap(),
            got,
            "{input}: not a fixed point"
        );
    }
}

#[test]
fn canonical_rejects() {
    assert!(matches!(
        canonical("ftp://example.com/"),
        Err(Error::UnsupportedScheme(_))
    ));
    assert!(matches!(
        canonical("mailto:a@b.c"),
        Err(Error::UnsupportedScheme(_))
    ));
    assert!(matches!(canonical("/relative"), Err(Error::InvalidUrl(_))));
    assert!(matches!(canonical("https://"), Err(Error::InvalidUrl(_))));
    assert!(matches!(
        canonical("https://exa mple.com/"),
        Err(Error::InvalidUrl(_))
    ));
}

#[test]
fn normalised_form() {
    let l = ParamLists::default();
    let cases = [
        ("https://example.com/", "https://example.com/"),
        ("https://example.com/?", "https://example.com/"),
        ("https://example.com/?&&", "https://example.com/"),
        // Sorted by key; a repeated key keeps its values' order.
        (
            "https://example.com/?b=2&a=1",
            "https://example.com/?a=1&b=2",
        ),
        (
            "https://example.com/?x=2&a=0&x=1",
            "https://example.com/?a=0&x=2&x=1",
        ),
        // Tracking and cache-busters.
        (
            "https://example.com/p?utm_source=nl&id=7&fbclid=abc&UTM_Medium=x",
            "https://example.com/p?id=7",
        ),
        (
            "https://example.com/app.js?_=1700000000000",
            "https://example.com/app.js",
        ),
        (
            "https://example.com/a?t=1700000000&page=2",
            "https://example.com/a?page=2",
        ),
        ("https://example.com/a?t=2", "https://example.com/a?t=2"),
        (
            "https://example.com/s.css?v=1700000000",
            "https://example.com/s.css?v=1700000000",
        ),
        // Encoded key names are recognised.
        (
            "https://example.com/?utm%5Fsource=x&q=1",
            "https://example.com/?q=1",
        ),
        // Keys without values, and values with `=`.
        (
            "https://example.com/?flag&a=b=c",
            "https://example.com/?a=b=c&flag",
        ),
        // Fragment is already gone.
        ("https://example.com/#top", "https://example.com/"),
    ];
    for (input, want) in cases {
        let c = canonical(input).unwrap();
        let n = c.normalised(&l);
        assert_eq!(n.as_str(), want, "{input}");
        assert_eq!(n.normalised(&l), n, "{input}: not idempotent");
        assert_eq!(canonical(n.as_str()).unwrap(), n, "{input}: not canonical");
    }
    // Per-site additions.
    let site = ParamLists::default().with_tracking("sid");
    let c = canonical("https://example.com/?sid=9&q=1").unwrap();
    assert_eq!(c.normalised(&site).as_str(), "https://example.com/?q=1");
    assert_eq!(
        c.normalised(&ParamLists::empty()).as_str(),
        "https://example.com/?q=1&sid=9"
    );
}

/// (pattern, URL, matches?)
const MATCHES: &[(&str, &str, bool)] = &[
    // The design's examples.
    (
        "https://*.example.com/advisories/**",
        "https://www.example.com/advisories/2026/a.html",
        true,
    ),
    (
        "https://*.example.com/advisories/**",
        "https://www.example.com/advisories/",
        true,
    ),
    (
        "https://*.example.com/advisories/**",
        "https://www.example.com/advisories?x=1",
        false,
    ),
    (
        "https://*.example.com/advisories/**",
        "https://a.b.example.com/advisories/x",
        false,
    ),
    (
        "https://*.example.com/advisories/**",
        "https://example.com/advisories/x",
        false,
    ),
    (
        "https://*.example.com/advisories/**",
        "http://www.example.com/advisories/x",
        false,
    ),
    (
        "https://*.example.com/advisories/**",
        "https://www.example.com/news/x",
        false,
    ),
    (
        "https://*.example.com/advisories/**",
        "https://www.evil.com/x.example.com/advisories/",
        false,
    ),
    ("**/login*", "https://example.com/login", true),
    (
        "**/login*",
        "https://example.com/a/b/login.php?next=/",
        true,
    ),
    ("**/login*", "https://example.com/login/help", false),
    ("**/login*", "https://login.example.com/", false),
    (
        "**?*sort=*",
        "https://example.com/list?page=2&sort=asc",
        true,
    ),
    ("**?*sort=*", "https://example.com/list?sort=asc", true),
    ("**?*sort=*", "https://example.com/list", false),
    // Host-only patterns cover the whole site, http and https.
    ("example.com", "https://example.com/", true),
    ("example.com", "http://example.com/a/b?c=d", true),
    ("example.com", "https://www.example.com/", false),
    ("example.com", "wss://example.com/", false),
    ("Example.COM", "https://example.com/", true),
    ("**.example.com", "https://a.b.example.com/x", true),
    ("**.example.com", "https://example.com/x", false),
    // Ports.
    ("example.com", "https://example.com:8443/", false),
    ("example.com:*", "https://example.com:8443/", true),
    ("localhost:8080/**", "http://localhost:8080/x", true),
    ("[::1]:8080", "http://[::1]:8080/", true),
    // Schemes.
    ("*://example.com/", "wss://example.com/", true),
    ("http://example.com/", "https://example.com/", false),
    // Path segments: `*` stays within one, and may be empty.
    (
        "example.com/docs/*",
        "https://example.com/docs/index.html",
        true,
    ),
    ("example.com/docs/*", "https://example.com/docs/", true),
    ("example.com/docs/*", "https://example.com/docs/a/b", false),
    ("example.com/*/edit", "https://example.com/42/edit", true),
    ("example.com/a/**/z", "https://example.com/a/z", false),
    ("example.com/a/**/z", "https://example.com/a/b/c/z", true),
    // Paths are case-sensitive; literals are compared in canonical form.
    ("example.com/Docs/**", "https://example.com/docs/x", false),
    (
        "example.com/café/*",
        "https://example.com/caf%C3%A9/x",
        true,
    ),
    (
        "example.com/caf%c3%a9/*",
        "https://example.com/caf%C3%A9/x",
        true,
    ),
    ("example.com/%7Euser", "https://example.com/~user", true),
    ("bücher.example", "https://xn--bcher-kva.example/", true),
    // Query parts: an empty query part means "no query".
    ("example.com/s?q=*", "https://example.com/s?q=rust", true),
    ("example.com/s?q=*", "https://example.com/s", false),
    ("example.com/s?", "https://example.com/s", true),
    ("example.com/s?", "https://example.com/s?q=1", false),
    // Escapes.
    ("example.com/a\\*b", "https://example.com/a*b", true),
    ("example.com/a\\*b", "https://example.com/axb", false),
    ("example.com/a\\?b", "https://example.com/a?b", false),
    // Regular expressions search the whole URL.
    ("re:/item/[0-9]+$", "https://shop.example/item/123", true),
    ("re:/item/[0-9]+$", "https://shop.example/item/12a", false),
    (
        "re:^https://(www\\.)?example\\.com/",
        "https://www.example.com/x",
        true,
    ),
    (
        "re:^https://(www\\.)?example\\.com/",
        "https://evil.com/?https://example.com/",
        false,
    ),
];

#[test]
fn pattern_matches() {
    let l = ParamLists::default();
    for &(pattern, url, want) in MATCHES {
        let p = Pattern::parse(pattern).unwrap_or_else(|e| panic!("{pattern}: {e}"));
        let u = canonical(url).unwrap().normalised(&l);
        assert_eq!(p.matches(&u), want, "{pattern} vs {url} ({u})");
    }
}

#[test]
fn matching_uses_the_normalised_url() {
    let p = Pattern::parse("example.com/p?id=*").unwrap();
    let u = canonical("https://example.com/p?utm_source=x&id=7").unwrap();
    assert!(!p.matches(&u));
    assert!(p.matches(&u.normalised(&ParamLists::default())));
}

#[test]
fn pattern_rejects() {
    for bad in [
        "",
        "re:",
        "re:(",
        "://example.com",
        "https://",
        "https:///path",
        "/path",
        "?q",
        "example.com\\",
    ] {
        assert!(
            matches!(Pattern::parse(bad), Err(Error::InvalidPattern { .. })),
            "{bad:?} was accepted"
        );
    }
    assert!(Pattern::parse(&"a".repeat(5000)).is_err());
    // A regular expression too large to compile is refused, not built.
    assert!(Pattern::parse("re:(a{1000}){1000}").is_err());
    assert!(Pattern::parse("re:x").unwrap().is_regex());
    assert!(!Pattern::parse("x.org").unwrap().is_regex());
}

#[test]
fn site_matching_ignores_path_and_query() {
    let site = |u: &str| canonical(u).unwrap();
    let p = Pattern::parse("https://*.example.com/advisories/**").unwrap();
    assert!(p.may_match_site(&site("https://www.example.com/")));
    assert!(!p.may_match_site(&site("https://example.com/")));
    assert!(!p.may_match_site(&site("http://www.example.com/")));
    assert!(!p.may_match_site(&site("https://www.example.com:8443/")));
    let p = Pattern::parse("**/login*").unwrap();
    assert!(p.may_match_site(&site("https://any.host/")));
    let p = Pattern::parse("example.com:*").unwrap();
    assert!(p.may_match_site(&site("https://example.com:8443/")));
    assert!(
        Pattern::parse("re:nothing")
            .unwrap()
            .may_match_site(&site("https://a.b/"))
    );
}
