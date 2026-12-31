// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Canonical and normalised forms are fixed points, and a URL matches the
//! wildcard pattern that spells it out.

#![no_main]

use ferovault_urlnorm::{CanonicalUrl, ParamLists, Pattern, canonical};
use libfuzzer_sys::fuzz_target;

fn check(c: &CanonicalUrl) {
    let again = canonical(c.as_str()).expect("canonical output parses");
    assert_eq!(&again, c, "canonical is not a fixed point");
    let l = ParamLists::default();
    let n = c.normalised(&l);
    assert_eq!(n.normalised(&l), n, "normalised is not idempotent");
    assert_eq!(canonical(n.as_str()).expect("normalised output parses"), n);

    let esc = |s: &str| s.replace('\\', "\\\\").replace('*', "\\*");
    let p = format!(
        "{}://{}{}?{}",
        n.scheme(),
        esc(&n.authority()),
        esc(n.path()),
        esc(n.query().unwrap_or(""))
    );
    let pat = Pattern::parse(&p).expect("literal pattern parses");
    assert!(pat.matches(&n), "{n} does not match {p}");
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(c) = canonical(s) {
        check(&c);
    }
    // Most inputs are not URLs at all; also try them as a path and query.
    if let Ok(c) = canonical(&format!("https://example.com/{s}")) {
        check(&c);
    }
});
