// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Checking a response against a rule's criteria.
//!
//! Criteria are checked on what is known. Something unknown (no size, no
//! `Last-Modified`, no language tag) passes: keeping too much is better
//! than losing a page. Language, text and selector criteria apply to pages
//! only. The images, styles and scripts of a kept page are kept with it;
//! only the size limit applies to them.

use scraper::{Html, Node, Selector};

use crate::schema::Criteria;

/// What is known about a response.
#[derive(Clone, Copy, Debug, Default)]
pub struct Facts<'a> {
    /// HTTP status.
    pub status: u16,
    /// The `Content-Type` header.
    pub content_type: Option<&'a str>,
    /// Body length.
    pub size: Option<u64>,
    /// The `Last-Modified` header.
    pub last_modified: Option<&'a str>,
    /// Link depth from the crawl start.
    pub depth: Option<u32>,
    /// The page, for a document.
    pub page: Option<Page<'a>>,
}

/// A page's decoded HTML.
#[derive(Clone, Copy, Debug)]
pub struct Page<'a> {
    /// The HTML (or as much as is known of it).
    pub html: &'a str,
    /// The `Content-Language` header.
    pub content_language: Option<&'a str>,
}

/// How a response relates to its capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A page, or a file fetched on its own: every criterion applies.
    Main,
    /// A file a kept page needs: only the size limit applies.
    Requisite,
}

/// The result of a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Keep the response.
    Keep,
    /// Keep the exchange, but not its body (larger than `max_size`).
    KeepWithoutBody(String),
    /// Do not keep it.
    Reject {
        /// The criterion, as named in the rule file.
        criterion: &'static str,
        /// Why, for dry runs and logs.
        detail: String,
    },
}

impl Verdict {
    /// True unless rejected.
    pub fn keeps(&self) -> bool {
        !matches!(self, Verdict::Reject { .. })
    }
}

/// Criteria ready to check.
#[derive(Debug)]
pub(crate) struct Compiled {
    pub spec: Criteria,
    pub selector: Option<Selector>,
    /// `modified_after` as milliseconds since the Unix epoch.
    pub modified_after: Option<i64>,
}

fn reject(criterion: &'static str, detail: String) -> Verdict {
    Verdict::Reject { criterion, detail }
}

/// `text/html; charset=utf-8` -> `text/html`.
fn media_type(ct: &str) -> String {
    ct.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn type_matches(pattern: &str, actual: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    if p == "*/*" || p == actual {
        return true;
    }
    p.strip_suffix("/*")
        .is_some_and(|major| actual.split('/').next() == Some(major))
}

/// An HTTP date (IMF-fixdate, RFC 9110) as milliseconds since the epoch.
fn http_date(s: &str) -> Option<i64> {
    let fmt = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    let t = time::PrimitiveDateTime::parse(s.trim(), &fmt).ok()?;
    Some((t.assume_utc().unix_timestamp_nanos() / 1_000_000) as i64)
}

impl Compiled {
    pub(crate) fn check(&self, f: &Facts<'_>, role: Role) -> Verdict {
        let c = &self.spec;
        let size_note = match (c.max_size, f.size) {
            (Some(max), Some(n)) if n > max.0 => {
                Some(format!("{n} bytes is above max_size {} bytes", max.0))
            }
            _ => None,
        };
        if role == Role::Requisite {
            return match size_note {
                Some(n) => Verdict::KeepWithoutBody(n),
                None => Verdict::Keep,
            };
        }
        if !c.status.is_empty() && !c.status.contains(&f.status) {
            return reject(
                "status",
                format!("status {} is not in {:?}", f.status, c.status),
            );
        }
        if !c.content_type.is_empty() {
            let actual = f.content_type.map(media_type).unwrap_or_default();
            if !c.content_type.iter().any(|p| type_matches(p, &actual)) {
                return reject(
                    "content_type",
                    format!("{actual:?} is not in {:?}", c.content_type),
                );
            }
        }
        if let (Some(min), Some(n)) = (c.min_size, f.size)
            && n < min.0
        {
            return reject("min_size", format!("{n} bytes is below {} bytes", min.0));
        }
        if let (Some(max), Some(d)) = (c.max_depth, f.depth)
            && d > max
        {
            return reject("max_depth", format!("depth {d} is above {max}"));
        }
        if let (Some(after), Some(lm)) = (self.modified_after, f.last_modified.and_then(http_date))
            && lm < after
        {
            return reject(
                "modified_after",
                format!(
                    "Last-Modified {:?} is before {}",
                    f.last_modified.unwrap_or(""),
                    c.modified_after
                        .as_ref()
                        .map(|d| d.to_string())
                        .unwrap_or_default()
                ),
            );
        }
        if let Some(page) = &f.page
            && (!c.language.is_empty() || !c.text_any.is_empty() || self.selector.is_some())
        {
            let doc = Html::parse_document(page.html);
            if !c.language.is_empty() {
                let lang = page
                    .content_language
                    .and_then(|l| l.split(',').next())
                    .map(str::to_owned)
                    .or_else(|| html_lang(&doc));
                if let Some(lang) = lang {
                    let primary = lang.trim().to_ascii_lowercase();
                    let ok = c.language.iter().any(|want| {
                        let w = want.to_ascii_lowercase();
                        primary == w || primary.starts_with(&format!("{w}-"))
                    });
                    if !ok {
                        return reject(
                            "language",
                            format!("language {lang:?} is not in {:?}", c.language),
                        );
                    }
                }
            }
            if !c.text_any.is_empty() {
                let text = visible_text(&doc).to_lowercase();
                if !c.text_any.iter().any(|t| text.contains(&t.to_lowercase())) {
                    return reject(
                        "text_any",
                        format!("the text contains none of {:?}", c.text_any),
                    );
                }
            }
            if let Some(sel) = &self.selector
                && doc.select(sel).next().is_none()
            {
                return reject(
                    "selector",
                    format!("nothing matches {:?}", c.selector.as_deref().unwrap_or("")),
                );
            }
        }
        match size_note {
            Some(n) => Verdict::KeepWithoutBody(n),
            None => Verdict::Keep,
        }
    }
}

fn html_lang(doc: &Html) -> Option<String> {
    let sel = Selector::parse("html[lang]").ok()?;
    doc.select(&sel)
        .next()
        .and_then(|e| e.value().attr("lang"))
        .map(str::to_owned)
}

/// Text outside `script`, `style`, `noscript` and `template`.
fn visible_text(doc: &Html) -> String {
    let mut out = String::new();
    for node in doc.tree.nodes() {
        let Node::Text(t) = node.value() else {
            continue;
        };
        let hidden = node.ancestors().any(|a| {
            a.value()
                .as_element()
                .is_some_and(|e| matches!(e.name(), "script" | "style" | "noscript" | "template"))
        });
        if !hidden {
            out.push_str(t);
            out.push(' ');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types_and_dates() {
        assert!(type_matches("image/*", "image/png"));
        assert!(type_matches("TEXT/HTML", "text/html"));
        assert!(!type_matches("image/*", "text/html"));
        assert_eq!(media_type("text/html; charset=utf-8"), "text/html");
        assert_eq!(
            http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777_000)
        );
        assert_eq!(http_date("yesterday"), None);
    }

    #[test]
    fn text_skips_scripts() {
        let d =
            Html::parse_document("<p>Hello</p><script>var secret='x'</script><style>p{}</style>");
        let t = visible_text(&d);
        assert!(t.contains("Hello") && !t.contains("secret") && !t.contains("p{}"));
    }
}
