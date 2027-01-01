// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Comparisons on demand, from the archive: two captures, or a whole site
//! at two moments.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::ops::RangeInclusive;

use ferovault_store::{CaptureId, Exchange, Hash, Manifest, Store};
use scraper::Selector;

use crate::site::page_verdict;
use crate::site::{PageVersion, SiteDiff, compare_site};
use crate::structure::{Structure, StructureDiff, compare_structure};
use crate::visual::{Image, VisualDiff, compare_images, highlight};
use crate::{Text, Verdict};

/// Largest decoded page body read for a comparison.
pub const MAX_BODY: usize = 32 << 20;

/// Kind of the screenshot attachment of a capture.
pub const SCREENSHOT: &str = "screenshot";

/// Why a comparison could not be made.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] ferovault_store::Error),
    /// A screenshot could not be read.
    #[error(transparent)]
    Visual(#[from] crate::visual::VisualError),
}

/// The page of a capture: its main document.
#[derive(Clone, Debug)]
pub struct Page {
    /// The page URL.
    pub url: String,
    /// When it was captured.
    pub captured_at: i64,
    /// Status of the main document (after redirects in the capture).
    pub status: u16,
    /// Its response headers.
    pub headers: Vec<(String, String)>,
    /// The decoded body, if there was one that could be decoded.
    pub body: Option<Vec<u8>>,
    /// Whether it is HTML.
    pub html: bool,
    /// The store hash of the body as received.
    pub body_hash: Option<Hash>,
    /// The screenshot attachment, if any.
    pub screenshot: Option<Hash>,
}

fn header<'a>(e: &'a Exchange, name: &str) -> Option<&'a str> {
    e.response_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value.as_bytes()).ok())
}

/// The whole decoded body, or None if it does not decode or is too large.
pub fn decode(content_encoding: Option<&str>, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    let enc = content_encoding.unwrap_or("").trim().to_ascii_lowercase();
    let mut out = Vec::new();
    let cap = limit as u64 + 1;
    let r = match enc.as_str() {
        "" | "identity" => {
            out.extend_from_slice(body);
            Ok(0)
        }
        "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(body)
            .take(cap)
            .read_to_end(&mut out),
        "deflate" => flate2::read::ZlibDecoder::new(body)
            .take(cap)
            .read_to_end(&mut out)
            .or_else(|_| {
                out.clear();
                flate2::read::DeflateDecoder::new(body)
                    .take(cap)
                    .read_to_end(&mut out)
            }),
        "br" => brotli::Decompressor::new(body, 4096)
            .take(cap)
            .read_to_end(&mut out),
        _ => return None,
    };
    (r.is_ok() && out.len() <= limit).then_some(out)
}

/// The main document of a capture: the first GET of the page URL,
/// following redirects recorded in the same capture.
pub fn page(store: &Store, id: CaptureId) -> Result<Page, ArchiveError> {
    let m: Manifest = store.manifest(id)?;
    let screenshot = m
        .attachments
        .iter()
        .find(|a| a.kind == SCREENSHOT)
        .map(|a| a.hash);
    let mut url = m.page_url.clone();
    let mut doc = None;
    for _ in 0..6 {
        let Some(e) = m
            .exchanges
            .iter()
            .find(|e| e.method == "GET" && e.url == url)
        else {
            break;
        };
        doc = Some(e);
        match (e.status, header(e, "location")) {
            (300..=399, Some(l)) => match url::Url::parse(&url).and_then(|u| u.join(l)) {
                Ok(next) => url = next.into(),
                Err(_) => break,
            },
            _ => break,
        }
    }
    let Some(e) = doc else {
        return Ok(Page {
            url: m.page_url,
            captured_at: m.captured_at,
            status: 0,
            headers: Vec::new(),
            body: None,
            html: false,
            body_hash: None,
            screenshot,
        });
    };
    let body = match e.response_body {
        Some(h) => decode(header(e, "content-encoding"), &store.get(&h)?, MAX_BODY),
        None => None,
    };
    Ok(Page {
        url: m.page_url.clone(),
        captured_at: m.captured_at,
        status: e.status,
        headers: e
            .response_headers
            .iter()
            .map(|h| {
                (
                    h.name.clone(),
                    String::from_utf8_lossy(h.value.as_bytes()).into_owned(),
                )
            })
            .collect(),
        html: header(e, "content-type").is_some_and(|c| c.to_ascii_lowercase().contains("html")),
        body,
        body_hash: e.response_body,
        screenshot,
    })
}

/// What to compare and how.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Regions to leave out of the text.
    pub ignore: Vec<Selector>,
    /// Significance threshold, as a fraction.
    pub alert_at: Option<f64>,
}

/// Two captures compared, all five steps that apply.
#[derive(Clone, Debug)]
pub struct CaptureDiff {
    /// Steps 2 and 3.
    pub text: Verdict,
    /// Step 4, for two HTML pages.
    pub structure: Option<StructureDiff>,
    /// Step 5, when both captures have a screenshot.
    pub visual: Option<VisualDiff>,
    /// The new screenshot with the changes highlighted (PNG).
    pub highlighted: Option<Vec<u8>>,
}

impl fmt::Display for CaptureDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.text)?;
        if let Some(s) = &self.structure
            && !s.is_empty()
        {
            write!(f, "structure:\n{s}")?;
        }
        if let Some(v) = &self.visual {
            write!(f, "{v}")?;
        }
        Ok(())
    }
}

fn text_of(p: &Page, o: &Options) -> Option<Text> {
    match (&p.body, p.html) {
        (Some(b), true) => Some(Text::from_html(&String::from_utf8_lossy(b), &o.ignore)),
        _ => None,
    }
}

fn version(p: &Page, o: &Options) -> PageVersion {
    PageVersion {
        hash: p
            .body_hash
            .map(|h| h.as_bytes().to_vec())
            .unwrap_or_default(),
        text: text_of(p, o),
    }
}

/// Compare two captures: text (steps 2 and 3), then structure and the
/// screenshots (steps 4 and 5) when opened, as here.
pub fn compare_captures(
    store: &Store,
    old: CaptureId,
    new: CaptureId,
    o: &Options,
) -> Result<CaptureDiff, ArchiveError> {
    let (a, b) = (page(store, old)?, page(store, new)?);
    let text = page_verdict(&version(&a, o), &version(&b, o), o.alert_at);
    let structure = match (&a.body, &b.body, a.html && b.html) {
        (Some(x), Some(y), true) => Some(compare_structure(
            &Structure::from_html(&String::from_utf8_lossy(x), &a.url, Some(&a.headers)),
            &Structure::from_html(&String::from_utf8_lossy(y), &b.url, Some(&b.headers)),
        )),
        _ => None,
    };
    let (mut visual, mut highlighted) = (None, None);
    if let (Some(x), Some(y)) = (a.screenshot, b.screenshot) {
        let (x, y) = (
            Image::from_png(&store.get(&x)?)?,
            Image::from_png(&store.get(&y)?)?,
        );
        let d = compare_images(&x, &y);
        highlighted = (!d.is_empty()).then(|| highlight(&y, &d).to_png());
        visual = Some(d);
    }
    Ok(CaptureDiff {
        text,
        structure,
        visual,
        highlighted,
    })
}

/// One version of a site: the latest good capture of each page under
/// `prefix` taken within `when` (ms since the epoch, for example the time
/// of one crawl run). A page without a capture in that time is not in that
/// version, so comparing two runs shows removed pages.
pub fn site_at(
    store: &Store,
    prefix: &str,
    when: RangeInclusive<i64>,
) -> Result<BTreeMap<String, CaptureId>, ArchiveError> {
    let mut best: BTreeMap<String, (i64, CaptureId)> = BTreeMap::new();
    for c in store.captures()? {
        if !c.page_url.starts_with(prefix) || !when.contains(&c.captured_at) {
            continue;
        }
        if best
            .get(&c.page_url)
            .is_some_and(|(t, _)| *t > c.captured_at)
        {
            continue;
        }
        if store.manifest(c.id)?.failed.is_some() {
            continue;
        }
        best.insert(c.page_url, (c.captured_at, c.id));
    }
    Ok(best.into_iter().map(|(u, (_, id))| (u, id)).collect())
}

/// Compare two versions of a site (see [`site_at`]).
pub fn compare_site_at(
    store: &Store,
    prefix: &str,
    old: RangeInclusive<i64>,
    new: RangeInclusive<i64>,
    o: &Options,
) -> Result<SiteDiff, ArchiveError> {
    let mut sides = Vec::new();
    for at in [old, new] {
        let mut m = BTreeMap::new();
        for (u, id) in site_at(store, prefix, at)? {
            let p = page(store, id)?;
            if (200..300).contains(&p.status) {
                m.insert(u, version(&p, o));
            }
        }
        sides.push(m);
    }
    Ok(compare_site(&sides[0], &sides[1], o.alert_at))
}
