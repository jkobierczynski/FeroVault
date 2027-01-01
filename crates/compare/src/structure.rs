// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 4: the structure of a page. Links, headings, forms, scripts and
//! response headers, as sets, and which were added or removed.

use std::collections::BTreeSet;
use std::fmt;

use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use url::Url;

/// Response headers that change on every answer and say nothing about the
/// page.
const VOLATILE: [&str; 24] = [
    "age",
    "alt-svc",
    "cf-cache-status",
    "cf-ray",
    "connection",
    "content-length",
    "date",
    "etag",
    "expires",
    "keep-alive",
    "last-modified",
    "nel",
    "report-to",
    "server-timing",
    "set-cookie",
    "traceparent",
    "transfer-encoding",
    "via",
    "x-amz-cf-id",
    "x-cache",
    "x-cache-hits",
    "x-request-id",
    "x-served-by",
    "x-timer",
];

/// What an item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A link target (`a`, `area`), absolute, without fragment.
    Link,
    /// A heading: level and text, `h2 Downloads`.
    Heading,
    /// A form: method, action and field names, `POST https://x/login (user pass)`.
    Form,
    /// A script: its URL, or `inline` and a hash of its code.
    Script,
    /// A response header, `name: value` (volatile ones left out).
    Header,
}

impl Kind {
    /// Lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Link => "link",
            Kind::Heading => "heading",
            Kind::Form => "form",
            Kind::Script => "script",
            Kind::Header => "header",
        }
    }
}

/// The structure of one page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Structure {
    items: BTreeSet<(Kind, String)>,
    /// Whether the headers were known (a page loaded only in Chromium has
    /// none); headers are only compared when both sides have them.
    headers: bool,
}

/// What changed in the structure.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StructureDiff {
    /// Items in the new page only.
    pub added: Vec<(Kind, String)>,
    /// Items in the old page only.
    pub removed: Vec<(Kind, String)>,
}

impl StructureDiff {
    /// Nothing added or removed.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// FNV-1a, 64 bits: a short, stable name for inline code.
fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn sel(s: &str) -> Selector {
    Selector::parse(s).expect("fixed selector")
}

impl Structure {
    /// The structure of `html` at `url`. `headers` are the response
    /// headers, if known.
    pub fn from_html(html: &str, url: &str, headers: Option<&[(String, String)]>) -> Self {
        let doc = Html::parse_document(html);
        let page = Url::parse(url).ok();
        let base = doc
            .select(&sel("base[href]"))
            .next()
            .and_then(|b| b.value().attr("href"))
            .and_then(|h| page.as_ref().and_then(|p| p.join(h).ok()))
            .or(page);
        let abs = |h: &str| -> String {
            match base.as_ref().and_then(|b| b.join(h.trim()).ok()) {
                Some(mut u) => {
                    u.set_fragment(None);
                    u.into()
                }
                None => h.trim().to_owned(),
            }
        };
        let mut items = BTreeSet::new();
        for a in doc.select(&sel("a[href], area[href]")) {
            let h = a.value().attr("href").unwrap_or("");
            if h.trim_start().starts_with('#') || h.trim().is_empty() {
                continue;
            }
            items.insert((Kind::Link, abs(h)));
        }
        for h in doc.select(&sel("h1, h2, h3, h4, h5, h6")) {
            let t = squash(&h.text().collect::<String>());
            items.insert((Kind::Heading, format!("{} {t}", h.value().name())));
        }
        let fields = sel("input[name], select[name], textarea[name], button[name]");
        for f in doc.select(&sel("form")) {
            let method = f
                .value()
                .attr("method")
                .unwrap_or("get")
                .to_ascii_uppercase();
            let action = f.value().attr("action").map_or_else(|| abs(""), abs);
            let names: Vec<&str> = f
                .select(&fields)
                .filter_map(|e| e.value().attr("name"))
                .collect();
            items.insert((
                Kind::Form,
                format!("{method} {action} ({})", names.join(" ")),
            ));
        }
        for s in doc.select(&sel("script")) {
            match s.value().attr("src") {
                Some(src) => {
                    items.insert((Kind::Script, abs(src)));
                }
                None => {
                    let code = s.text().collect::<String>();
                    if !code.trim().is_empty() {
                        items.insert((Kind::Script, format!("inline {:016x}", fnv(code.trim()))));
                    }
                }
            }
        }
        if let Some(hs) = headers {
            for (n, v) in hs {
                let n = n.to_ascii_lowercase();
                if !VOLATILE.contains(&n.as_str()) {
                    items.insert((Kind::Header, format!("{n}: {}", v.trim())));
                }
            }
        }
        Structure {
            items,
            headers: headers.is_some(),
        }
    }

    /// All items.
    pub fn items(&self) -> impl Iterator<Item = &(Kind, String)> {
        self.items.iter()
    }

    /// For storing between checks.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("plain data")
    }

    /// Read a stored structure back.
    pub fn from_json(s: &str) -> Option<Self> {
        serde_json::from_str(s).ok()
    }
}

/// Step 4: what was added and removed between two structures.
pub fn compare_structure(old: &Structure, new: &Structure) -> StructureDiff {
    let both = old.headers && new.headers;
    let keep = |i: &&(Kind, String)| both || i.0 != Kind::Header;
    StructureDiff {
        added: new
            .items
            .difference(&old.items)
            .filter(keep)
            .cloned()
            .collect(),
        removed: old
            .items
            .difference(&new.items)
            .filter(keep)
            .cloned()
            .collect(),
    }
}

impl fmt::Display for StructureDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Removed before added, per kind, in a stable order.
        let mut lines: Vec<(Kind, u8, &str)> = self
            .removed
            .iter()
            .map(|(k, v)| (*k, 0, v.as_str()))
            .chain(self.added.iter().map(|(k, v)| (*k, 1, v.as_str())))
            .collect();
        lines.sort();
        for (k, sign, v) in lines {
            writeln!(
                f,
                "{} {} {v}",
                if sign == 0 { '-' } else { '+' },
                k.as_str()
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_and_diff() {
        let old = r##"<html><head><base href="/docs/"><script src="app.js"></script>
            <script> var a = 1; </script></head><body>
            <h1>Router   X1</h1><a href="manual.pdf#p2">Manual</a><a href="#top">top</a>
            <form method=post action="/login"><input name=user><input name=pass></form>
            </body></html>"##;
        let h = vec![
            ("Content-Type".to_owned(), "text/html".to_owned()),
            ("Date".to_owned(), "x".to_owned()),
        ];
        let s = Structure::from_html(old, "https://e.test/a/index.html", Some(&h));
        let got: Vec<String> = s
            .items()
            .map(|(k, v)| format!("{} {v}", k.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                "link https://e.test/docs/manual.pdf",
                "heading h1 Router X1",
                "form POST https://e.test/login (user pass)",
                "script https://e.test/docs/app.js",
                format!("script inline {:016x}", fnv("var a = 1;")).as_str(),
                "header content-type: text/html",
            ]
        );
        let new = old
            .replace("Router   X1", "Router X2")
            .replace("<input name=pass>", "");
        let n = Structure::from_html(&new, "https://e.test/a/index.html", None);
        // Headers are not compared when one side has none.
        assert_eq!(
            compare_structure(&s, &n).to_string(),
            "- heading h1 Router X1\n+ heading h1 Router X2\n\
             - form POST https://e.test/login (user pass)\n+ form POST https://e.test/login (user)\n"
        );
        assert_eq!(Structure::from_json(&s.to_json()), Some(s));
    }
}
