// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The readable text of a page, word by word, with the region of each word.

use std::collections::HashSet;

use ego_tree::NodeId;
use scraper::{ElementRef, Html, Selector};
use serde::{Deserialize, Serialize};

/// Elements whose text is not readable.
const HIDDEN: [&str; 6] = ["script", "style", "noscript", "template", "svg", "head"];

/// Tags that name a region on their own when they have no id or class.
const NAMED_TAGS: [&str; 1] = ["time"];

/// The words of a page outside ignored regions, in order, and the region
/// each word is in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Text {
    words: Vec<String>,
    /// Region names; index 0 is "no region".
    regions: Vec<String>,
    /// For each word, its index in `regions`.
    region_of: Vec<u32>,
}

/// A stored text that cannot be read back.
#[derive(Debug, thiserror::Error)]
#[error("stored text: {0}")]
pub struct TextError(#[from] serde_json::Error);

/// The region of an element: `#id`, else `tag.class` (first class), else
/// a named tag such as `time`.
fn region_of(e: ElementRef<'_>) -> Option<String> {
    let v = e.value();
    if let Some(id) = v.id().filter(|s| !s.is_empty()) {
        return Some(format!("#{id}"));
    }
    if let Some(c) = v.classes().next() {
        return Some(format!("{}.{c}", v.name()));
    }
    NAMED_TAGS.contains(&v.name()).then(|| v.name().to_owned())
}

impl Text {
    /// The readable words of `html`, without the elements that `ignore`
    /// matches and without scripts, styles and the head.
    pub fn from_html(html: &str, ignore: &[Selector]) -> Self {
        let doc = Html::parse_document(html);
        let mut skip: HashSet<NodeId> = HashSet::new();
        for s in ignore {
            skip.extend(doc.select(s).map(|e| e.id()));
        }
        let mut t = Text {
            regions: vec![String::new()],
            ..Text::default()
        };
        for node in doc.tree.root().descendants() {
            let Some(text) = node.value().as_text() else {
                continue;
            };
            let mut region: Option<String> = None;
            let mut hidden = false;
            for a in node.ancestors() {
                if skip.contains(&a.id()) {
                    hidden = true;
                    break;
                }
                if let Some(e) = ElementRef::wrap(a) {
                    if HIDDEN.contains(&e.value().name()) {
                        hidden = true;
                        break;
                    }
                    if region.is_none() {
                        region = region_of(e);
                    }
                }
            }
            if hidden {
                continue;
            }
            let idx = match region {
                None => 0,
                Some(r) => match t.regions.iter().position(|x| *x == r) {
                    Some(i) => i as u32,
                    None => {
                        t.regions.push(r);
                        (t.regions.len() - 1) as u32
                    }
                },
            };
            for w in text.split_whitespace() {
                t.words.push(w.to_owned());
                t.region_of.push(idx);
            }
        }
        t
    }

    /// The words, in page order.
    pub fn words(&self) -> &[String] {
        &self.words
    }

    /// The region of word `i`, if it is in one.
    pub fn region(&self, i: usize) -> Option<&str> {
        let r = *self.region_of.get(i)? as usize;
        (r != 0).then(|| self.regions[r].as_str())
    }

    /// For storing between checks.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("plain data")
    }

    /// Read a stored text back.
    pub fn from_json(s: &str) -> Result<Self, TextError> {
        let t: Text = serde_json::from_str(s)?;
        if t.region_of.len() != t.words.len()
            || t.regions.is_empty()
            || t.region_of.iter().any(|r| *r as usize >= t.regions.len())
        {
            return Err(TextError(serde::de::Error::custom("inconsistent")));
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_regions_and_ignores() {
        let html = r#"<html><head><title>T</title><style>p{}</style></head><body>
            <p>Hello <b>big</b> world</p>
            <div id="stock"><span class="n">3</span> left</div>
            <time datetime="x">12:00</time>
            <div class="ad">Buy now</div>
            <script>var x = "hidden";</script><noscript>no js</noscript>
            </body></html>"#;
        let t = Text::from_html(html, &[Selector::parse(".ad").unwrap()]);
        assert_eq!(t.words(), ["Hello", "big", "world", "3", "left", "12:00"]);
        let r: Vec<Option<&str>> = (0..t.words().len()).map(|i| t.region(i)).collect();
        assert_eq!(
            r,
            vec![
                None,
                None,
                None,
                Some("span.n"),
                Some("#stock"),
                Some("time")
            ]
        );
        let back = Text::from_json(&t.to_json()).unwrap();
        assert_eq!(back, t);
        assert!(Text::from_json(r#"{"words":["a"],"regions":[""],"region_of":[5]}"#).is_err());
    }
}
