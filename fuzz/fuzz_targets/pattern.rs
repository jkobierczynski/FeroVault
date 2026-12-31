// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Parsing and matching arbitrary patterns never panics.
//!
//! Input: a pattern, a NUL byte, then a URL or URL tail.

#![no_main]

use ferovault_urlnorm::{ParamLists, Pattern, canonical};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let (pattern, url) = s.split_once('\0').unwrap_or((s, "https://example.com/"));
    let Ok(p) = Pattern::parse(pattern) else {
        return;
    };
    for u in [url.to_owned(), format!("https://example.com/{url}")] {
        if let Ok(c) = canonical(&u) {
            let _ = p.matches(&c);
            let _ = p.matches(&c.normalised(&ParamLists::default()));
        }
    }
});
