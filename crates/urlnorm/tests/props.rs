// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Properties over generated URLs. The fuzz targets in `fuzz/` check the
//! same properties on arbitrary input.

use ferovault_urlnorm::{CanonicalUrl, ParamLists, Pattern, canonical};
use proptest::prelude::*;

fn piece() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9._~-]{0,8}",
        Just(".".to_owned()),
        Just("..".to_owned()),
        "%[0-9a-fA-F]{2}",
        "[ äé€😀*?&=+;:@!$'()]{1,3}",
        "%[0-9a-zA-Z]{0,2}",
    ]
}

fn url() -> impl Strategy<Value = String> {
    let scheme = prop_oneof![Just("http"), Just("HTTPS"), Just("ws"), Just("wss")];
    let label = prop_oneof![
        "[a-zA-Z0-9-]{1,8}",
        Just("bücher".to_owned()),
        Just("xn--bcher-kva".to_owned())
    ];
    let host = prop_oneof![
        (prop::collection::vec(label, 1..4), any::<bool>())
            .prop_map(|(l, dot)| l.join(".") + if dot { "." } else { "" }),
        Just("127.0.0.1".to_owned()),
        Just("[::1]".to_owned()),
    ];
    let port = prop_oneof![
        Just(String::new()),
        Just(":80".to_owned()),
        Just(":443".to_owned()),
        Just(":8080".to_owned())
    ];
    let path = prop::collection::vec(
        prop::collection::vec(piece(), 0..3).prop_map(|p| p.concat()),
        0..5,
    )
    .prop_map(|s| {
        if s.is_empty() {
            String::new()
        } else {
            format!("/{}", s.join("/"))
        }
    });
    let key = prop_oneof![
        Just("utm_source".to_owned()),
        Just("UTM_Campaign".to_owned()),
        Just("fbclid".to_owned()),
        Just("_".to_owned()),
        Just("t".to_owned()),
        "[a-z]{1,3}",
        "%[0-9a-fA-F]{2}[a-z]?",
    ];
    let value = prop_oneof![
        Just("1700000000000".to_owned()),
        "[a-zA-Z0-9]{0,4}",
        piece()
    ];
    let query = prop::option::of(prop::collection::vec(
        prop_oneof![
            (key, value).prop_map(|(k, v)| format!("{k}={v}")),
            Just(String::new()),
            "[a-z]{1,3}"
        ],
        0..5,
    ))
    .prop_map(|q| q.map(|q| format!("?{}", q.join("&"))).unwrap_or_default());
    let frag = prop::option::of("[a-z#?]{0,4}")
        .prop_map(|f| f.map(|f| format!("#{f}")).unwrap_or_default());
    (scheme, host, port, path, query, frag)
        .prop_map(|(s, h, p, pa, q, f)| format!("{s}://{h}{p}{pa}{q}{f}"))
}

fn check_fixed_points(c: &CanonicalUrl) -> Result<(), TestCaseError> {
    let again = canonical(c.as_str()).unwrap();
    prop_assert_eq!(&again, c, "canonical is not a fixed point");
    let l = ParamLists::default();
    let n = c.normalised(&l);
    prop_assert_eq!(&n.normalised(&l), &n, "normalised is not idempotent");
    prop_assert_eq!(
        &canonical(n.as_str()).unwrap(),
        &n,
        "normalised is not canonical"
    );
    Ok(())
}

/// A wildcard pattern that spells out exactly this URL.
fn literal_pattern(u: &CanonicalUrl) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('*', "\\*");
    let mut p = format!("{}://{}{}", u.scheme(), esc(&u.authority()), esc(u.path()));
    if let Some(q) = u.query() {
        p.push('?');
        p.push_str(&esc(q));
    } else {
        p.push('?');
    }
    p
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn generated_urls_are_fixed_points(s in url()) {
        if let Ok(c) = canonical(&s) {
            check_fixed_points(&c)?;
        }
    }

    #[test]
    fn arbitrary_strings_never_panic(s in "\\PC{0,40}", p in "\\PC{0,20}") {
        if let Ok(c) = canonical(&s) {
            check_fixed_points(&c)?;
        }
        if let Ok(c) = canonical(&format!("https://example.com/{s}")) {
            check_fixed_points(&c)?;
            if let Ok(pat) = Pattern::parse(&p) {
                let _ = pat.matches(&c);
            }
        }
    }

    #[test]
    fn a_url_matches_its_own_literal_pattern(s in url()) {
        if let Ok(c) = canonical(&s) {
            let n = c.normalised(&ParamLists::default());
            let p = literal_pattern(&n);
            let pat = Pattern::parse(&p).unwrap();
            prop_assert!(pat.matches(&n), "{} does not match {}", p, n);
            // And a different path does not.
            let other = canonical(&format!("{}x", n.as_str().split('?').next().unwrap())).unwrap();
            prop_assert!(!pat.matches(&other.normalised(&ParamLists::default())));
        }
    }
}
