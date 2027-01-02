// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Mark a page: fetch it once through the proxy, with the files its HTML
//! names (styles, scripts, images, frames), and have the proxy record them
//! even when no rule covers them.
//!
//! Every request carries `<token> mark` (see
//! [`ferovault_proxy::CRAWLER_HEADER`]), on the `CONNECT` too, so the
//! proxy decrypts the page's host and the hosts of its files for these
//! connections only. The browser's own traffic to those hosts is not
//! decrypted because of a mark. Never-intercept and tracker hosts, and URLs
//! on the never-archive list, are still not recorded.
//!
//! Pages and files on private network addresses are refused unless the
//! caller allows them, as in a crawl, so a hostile page cannot make the
//! server fetch from the local network.

use std::collections::BTreeSet;

use url::Url;

use crate::fetch::{Fetcher, PAGE_KEEP, Purpose};
use crate::private::resolves_private;

/// The most files fetched for one page.
pub const MAX_FILES: usize = 300;

/// How to mark.
#[derive(Clone, Copy, Debug, Default)]
pub struct MarkOptions {
    /// Allow the page and its files on private network addresses.
    pub private_network: bool,
}

/// What a mark fetched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarkReport {
    /// The page's HTTP status.
    pub status: u16,
    /// Files fetched for it.
    pub files: u64,
    /// Files that could not be fetched, with why.
    pub failed: Vec<(String, String)>,
    /// Files on private network addresses, not fetched.
    pub private: Vec<String>,
    /// Files past [`MAX_FILES`], not fetched.
    pub skipped: u64,
}

/// Why a page could not be marked.
#[derive(Debug, thiserror::Error)]
pub enum MarkError {
    /// Not an http or https URL.
    #[error("not an http or https URL: {0}")]
    Url(String),
    /// On a private network address, not allowed.
    #[error("{0} is on a private network address")]
    Private(String),
    /// The page could not be fetched.
    #[error("{0}")]
    Fetch(#[from] crate::fetch::FetchError),
}

/// Fetch a page and the files its HTML names, marked for recording.
pub async fn mark(fetcher: &Fetcher, url: &str, o: MarkOptions) -> Result<MarkReport, MarkError> {
    let page = Url::parse(url).map_err(|e| MarkError::Url(format!("{url}: {e}")))?;
    if !matches!(page.scheme(), "http" | "https") || page.host_str().is_none() {
        return Err(MarkError::Url(url.to_owned()));
    }
    if !o.private_network && resolves_private(&page).await {
        return Err(MarkError::Private(url.to_owned()));
    }
    let p = Purpose {
        dest: "document",
        referer: None,
        record: true,
        keep: PAGE_KEEP,
        cookie: None,
        extra: &[],
        attach: None,
        mark: true,
    };
    let got = fetcher.get(&page, p).await?;
    let mut report = MarkReport {
        status: got.status,
        ..MarkReport::default()
    };
    let is_html = got
        .header("content-type")
        .is_some_and(|c| c.to_ascii_lowercase().contains("html"));
    let Some(body) = got.body.filter(|_| is_html) else {
        return Ok(report);
    };
    let html = String::from_utf8_lossy(&body);
    let (found, _) = crate::links::find(&html, &page);
    let mut seen = BTreeSet::new();
    let page_url = page.as_str().to_owned();
    for (u, dest) in found.requisites {
        let Ok(file) = Url::parse(&u) else { continue };
        if !matches!(file.scheme(), "http" | "https") || !seen.insert(file.as_str().to_owned()) {
            continue;
        }
        if seen.len() > MAX_FILES {
            report.skipped += 1;
            continue;
        }
        if !o.private_network && resolves_private(&file).await {
            report.private.push(u);
            continue;
        }
        let p = Purpose {
            dest,
            referer: Some(&page_url),
            record: true,
            keep: 0,
            cookie: None,
            extra: &[],
            attach: None,
            mark: true,
        };
        match fetcher.get(&file, p).await {
            Ok(_) => report.files += 1,
            Err(e) => report.failed.push((u, e.to_string())),
        }
    }
    Ok(report)
}
