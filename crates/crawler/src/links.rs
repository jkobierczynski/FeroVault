// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Links and page requisites found in HTML.

use scraper::{Html, Selector};
use url::Url;

/// What a page links to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// Pages to follow (`a`, `area`), absolute, without fragment.
    pub links: Vec<String>,
    /// Files the page needs, with the `Sec-Fetch-Dest` to send for each.
    pub requisites: Vec<(String, &'static str)>,
}

/// `<meta name="robots" content="nofollow">` and the like.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MetaRobots {
    /// Do not follow the page's links.
    pub nofollow: bool,
}

fn sel(s: &str) -> Selector {
    Selector::parse(s).expect("static selector")
}

/// The largest candidate of a `srcset` (by width, else density).
fn best_srcset(srcset: &str) -> Option<&str> {
    let mut best: Option<(f64, &str)> = None;
    for cand in srcset.split(',') {
        let mut parts = cand.split_whitespace();
        let Some(url) = parts.next() else {
            continue;
        };
        let size = parts
            .next()
            .and_then(|d| {
                d.strip_suffix('w')
                    .or_else(|| d.strip_suffix('x'))
                    .and_then(|n| n.parse::<f64>().ok())
            })
            .unwrap_or(1.0);
        if best.is_none_or(|(s, _)| size > s) {
            best = Some((size, url));
        }
    }
    best.map(|(_, u)| u)
}

/// Find links and requisites in `html`, resolved against `base` (or the
/// page's `<base href>`). Only http and https URLs are returned, each once.
pub fn find(html: &str, base: &Url) -> (Found, MetaRobots) {
    let doc = Html::parse_document(html);
    let base = doc
        .select(&sel("base[href]"))
        .next()
        .and_then(|b| b.value().attr("href"))
        .and_then(|h| base.join(h).ok())
        .unwrap_or_else(|| base.clone());
    let abs = |raw: &str| -> Option<String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        let mut u = base.join(raw).ok()?;
        if !matches!(u.scheme(), "http" | "https") {
            return None;
        }
        u.set_fragment(None);
        Some(u.into())
    };
    let mut meta = MetaRobots::default();
    for m in doc.select(&sel("meta[name][content]")) {
        let name = m.value().attr("name").unwrap_or("").to_ascii_lowercase();
        if name == "robots" || name == "ferovault" {
            let c = m.value().attr("content").unwrap_or("").to_ascii_lowercase();
            if c.split(',')
                .any(|t| matches!(t.trim(), "nofollow" | "none"))
            {
                meta.nofollow = true;
            }
        }
    }
    let mut f = Found::default();
    let mut seen = std::collections::HashSet::new();
    if !meta.nofollow {
        for a in doc.select(&sel("a[href], area[href]")) {
            let rel = a.value().attr("rel").unwrap_or("").to_ascii_lowercase();
            if rel.split_whitespace().any(|r| r == "nofollow") {
                continue;
            }
            if let Some(u) = a.value().attr("href").and_then(abs)
                && seen.insert(u.clone())
            {
                f.links.push(u);
            }
        }
    }
    let mut req = |raw: Option<&str>, dest: &'static str| {
        if let Some(u) = raw.and_then(abs)
            && seen.insert(u.clone())
        {
            f.requisites.push((u, dest));
        }
    };
    for l in doc.select(&sel("link[href][rel]")) {
        let rel = l.value().attr("rel").unwrap_or("").to_ascii_lowercase();
        let rels: Vec<&str> = rel.split_whitespace().collect();
        let dest = if rels.contains(&"stylesheet") {
            "style"
        } else if rels
            .iter()
            .any(|r| matches!(*r, "icon" | "apple-touch-icon"))
        {
            "image"
        } else {
            continue;
        };
        req(l.value().attr("href"), dest);
    }
    for s in doc.select(&sel("script[src]")) {
        req(s.value().attr("src"), "script");
    }
    for i in doc.select(&sel("img")) {
        req(i.value().attr("src"), "image");
        req(i.value().attr("srcset").and_then(best_srcset), "image");
    }
    for s in doc.select(&sel("picture source[srcset]")) {
        req(s.value().attr("srcset").and_then(best_srcset), "image");
    }
    for v in doc.select(&sel("video[poster]")) {
        req(v.value().attr("poster"), "image");
    }
    (f, meta)
}

/// A page needs scripts to show its content if it has under this many
/// characters of visible text and at least one script.
pub const JS_TEXT_BELOW: usize = 256;

/// Whether an HTML page looks like it needs JavaScript: little visible text
/// (scripts, styles and templates left out) and at least one script.
pub fn needs_js(html: &str) -> bool {
    let doc = Html::parse_document(html);
    let scripts = doc.select(&sel("script")).count();
    if scripts == 0 {
        return false;
    }
    let mut text = 0;
    if let Some(body) = doc.select(&sel("body")).next() {
        for node in body.descendants() {
            if let Some(t) = node.value().as_text() {
                let hidden = node.ancestors().any(|a| {
                    a.value().as_element().is_some_and(|e| {
                        matches!(e.name(), "script" | "style" | "noscript" | "template")
                    })
                });
                if !hidden {
                    text += t.split_whitespace().map(str::len).sum::<usize>();
                }
            }
        }
    }
    text < JS_TEXT_BELOW
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_and_requisites() {
        let base = Url::parse("https://a.example/dir/page.html").unwrap();
        let html = r#"<html><head>
            <link rel="stylesheet" href="/s.css"><link rel="icon" href="fav.ico">
            <link rel="preconnect" href="https://cdn.example/">
            <script src="app.js"></script></head><body>
            <a href="next.html#top">n</a><a href="next.html">again</a>
            <a href="mailto:x@a.example">m</a><a href="https://b.example/">b</a>
            <a rel="nofollow" href="/ads">ad</a><a href="javascript:void(0)">j</a>
            <img src="p.jpg" srcset="p-400.jpg 400w, p-800.jpg 800w">
            <picture><source srcset="q.webp 1x, q@2x.webp 2x"><img src="q.jpg"></picture>
            </body></html>"#;
        let (f, m) = find(html, &base);
        assert!(!m.nofollow);
        assert_eq!(
            f.links,
            vec!["https://a.example/dir/next.html", "https://b.example/"]
        );
        let r: Vec<(&str, &str)> = f.requisites.iter().map(|(u, d)| (u.as_str(), *d)).collect();
        assert_eq!(
            r,
            vec![
                ("https://a.example/s.css", "style"),
                ("https://a.example/dir/fav.ico", "image"),
                ("https://a.example/dir/app.js", "script"),
                ("https://a.example/dir/p.jpg", "image"),
                ("https://a.example/dir/p-800.jpg", "image"),
                ("https://a.example/dir/q.jpg", "image"),
                ("https://a.example/dir/q@2x.webp", "image"),
            ]
        );
    }

    #[test]
    fn js_heuristic() {
        assert!(needs_js(
            r#"<div id=app></div><script src=app.js></script><noscript>Please enable JavaScript to see this long explanation of why</noscript>"#
        ));
        let long = "word ".repeat(100);
        assert!(!needs_js(&format!(
            "<p>{long}</p><script src=app.js></script>"
        )));
        assert!(!needs_js("<p>short, but no scripts</p>"));
    }

    #[test]
    fn base_href_and_meta_nofollow() {
        let base = Url::parse("https://a.example/x/").unwrap();
        let (f, _) = find(
            r#"<base href="https://a.example/other/"><a href="p">p</a>"#,
            &base,
        );
        assert_eq!(f.links, vec!["https://a.example/other/p"]);
        let (f, m) = find(
            r#"<meta name="robots" content="noindex, nofollow"><a href="p">p</a><img src="i.png">"#,
            &base,
        );
        assert!(m.nofollow);
        assert!(f.links.is_empty());
        assert_eq!(f.requisites.len(), 1, "requisites are still fetched");
    }
}
