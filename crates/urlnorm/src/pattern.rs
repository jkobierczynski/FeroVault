// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Wildcard and `re:` patterns. The syntax is in the crate docs.

use std::fmt;

use regex::{Regex, RegexBuilder};

use crate::canon::normalise_escapes;
use crate::{CanonicalUrl, Error, Result};

/// Longest pattern accepted.
const MAX_LEN: usize = 4096;
/// Memory cap for one compiled regular expression.
const SIZE_LIMIT: usize = 1 << 20;

/// A compiled wildcard or `re:` pattern.
#[derive(Clone)]
pub struct Pattern {
    source: String,
    kind: Kind,
}

#[derive(Clone)]
enum Kind {
    Glob(Glob),
    Re(Regex),
}

#[derive(Clone)]
struct Glob {
    /// `None`: http or https.
    scheme: Option<Regex>,
    /// `None`: any host.
    host: Option<Regex>,
    /// `None`: any path.
    path: Option<Regex>,
    /// `None`: any query, or none.
    query: Option<Regex>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tok {
    /// A character; `true` if it was escaped with `\`.
    Lit(char, bool),
    Star,
    Star2,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Scheme,
    Host,
    Path,
    Query,
}

impl Pattern {
    /// Parse a pattern.
    pub fn parse(src: &str) -> Result<Self> {
        let bad = |reason: &str| Error::InvalidPattern {
            pattern: src.to_owned(),
            reason: reason.to_owned(),
        };
        if src.len() > MAX_LEN {
            return Err(bad("longer than 4096 bytes"));
        }
        let kind = if let Some(re) = src.strip_prefix("re:") {
            if re.is_empty() {
                return Err(bad("empty regular expression"));
            }
            Kind::Re(
                RegexBuilder::new(re)
                    .size_limit(SIZE_LIMIT)
                    .build()
                    .map_err(|e| bad(&e.to_string()))?,
            )
        } else {
            Kind::Glob(parse_glob(src).map_err(|r| bad(&r))?)
        };
        Ok(Self {
            source: src.to_owned(),
            kind,
        })
    }

    /// The pattern as written.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// True for a `re:` pattern.
    pub fn is_regex(&self) -> bool {
        matches!(self.kind, Kind::Re(_))
    }

    /// Whether `url` matches. Pass the normalised URL
    /// ([`CanonicalUrl::normalised`]).
    pub fn matches(&self, url: &CanonicalUrl) -> bool {
        match &self.kind {
            Kind::Re(r) => r.is_match(url.as_str()),
            Kind::Glob(g) => {
                let scheme = match &g.scheme {
                    None => matches!(url.scheme(), "http" | "https"),
                    Some(r) => r.is_match(url.scheme()),
                };
                scheme
                    && g.host.as_ref().is_none_or(|r| r.is_match(&url.authority()))
                    && g.path.as_ref().is_none_or(|r| r.is_match(url.path()))
                    && g.query
                        .as_ref()
                        .is_none_or(|r| r.is_match(url.query().unwrap_or("")))
            }
        }
    }
}

impl Pattern {
    /// Whether some URL with the scheme and host (and port) of `url` could
    /// match, whatever its path and query. The proxy uses this to decide
    /// which hosts to intercept, when only the `CONNECT` target is known.
    /// A `re:` pattern could match any host, so it always answers true.
    pub fn may_match_site(&self, url: &CanonicalUrl) -> bool {
        match &self.kind {
            Kind::Re(_) => true,
            Kind::Glob(g) => {
                let scheme = match &g.scheme {
                    None => matches!(url.scheme(), "http" | "https"),
                    Some(r) => r.is_match(url.scheme()),
                };
                scheme && g.host.as_ref().is_none_or(|r| r.is_match(&url.authority()))
            }
        }
    }
}

impl std::str::FromStr for Pattern {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pattern({:?})", self.source)
    }
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for Pattern {}

fn tokens(src: &str) -> std::result::Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let mut it = src.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next() {
                Some(n) => out.push(Tok::Lit(n, true)),
                None => return Err("ends with a lone \\".into()),
            },
            '*' => {
                let mut n = 1;
                while it.peek() == Some(&'*') {
                    it.next();
                    n += 1;
                }
                out.push(if n == 1 { Tok::Star } else { Tok::Star2 });
            }
            c => out.push(Tok::Lit(c, false)),
        }
    }
    Ok(out)
}

fn is(t: Option<&Tok>, c: char) -> bool {
    t == Some(&Tok::Lit(c, false))
}

fn parse_glob(src: &str) -> std::result::Result<Glob, String> {
    let toks = tokens(src)?;
    if toks.is_empty() {
        return Err("empty pattern".into());
    }
    // `**`, `**/…` or `**?…`: any scheme and host.
    if toks[0] == Tok::Star2 && (toks.len() == 1 || is(toks.get(1), '/') || is(toks.get(1), '?')) {
        let q = toks.iter().position(|t| *t == Tok::Lit('?', false));
        let (path, query) = match q {
            Some(i) => (&toks[..i], Some(&toks[i + 1..])),
            None => (&toks[..], None),
        };
        return Ok(Glob {
            scheme: Some(compile(&[Tok::Star2], Part::Scheme)?),
            host: None,
            path: Some(compile(path, Part::Path)?),
            query: query.map(|q| compile(q, Part::Query)).transpose()?,
        });
    }
    let first_sep = toks
        .iter()
        .position(|t| *t == Tok::Lit('/', false) || *t == Tok::Lit('?', false))
        .unwrap_or(toks.len());
    let sep = (0..first_sep)
        .find(|&i| is(toks.get(i), ':') && is(toks.get(i + 1), '/') && is(toks.get(i + 2), '/'));
    let (scheme, rest) = match sep {
        Some(0) => return Err("empty scheme".into()),
        Some(i) => (Some(compile(&toks[..i], Part::Scheme)?), &toks[i + 3..]),
        None => (None, &toks[..]),
    };
    let host_end = rest
        .iter()
        .position(|t| *t == Tok::Lit('/', false) || *t == Tok::Lit('?', false))
        .unwrap_or(rest.len());
    if host_end == 0 {
        return Err("no host".into());
    }
    let host = compile(&rest[..host_end], Part::Host)?;
    let rest = &rest[host_end..];
    let q = rest.iter().position(|t| *t == Tok::Lit('?', false));
    let (path, query) = match q {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    Ok(Glob {
        scheme,
        host: Some(host),
        path: if path.is_empty() {
            None
        } else {
            Some(compile(path, Part::Path)?)
        },
        query: query.map(|q| compile(q, Part::Query)).transpose()?,
    })
}

/// Build an anchored regular expression for one part.
fn compile(toks: &[Tok], part: Part) -> std::result::Result<Regex, String> {
    let mut re = String::from("(?s)^(?:");
    let mut lit = String::new();
    let flush = |lit: &mut String, re: &mut String| -> std::result::Result<(), String> {
        if !lit.is_empty() {
            re.push_str(&regex::escape(&literal(lit, part)?));
            lit.clear();
        }
        Ok(())
    };
    for t in toks {
        match t {
            Tok::Lit(c, _) => lit.push(*c),
            Tok::Star => {
                flush(&mut lit, &mut re)?;
                re.push_str(match part {
                    Part::Host => "[^.]*",
                    Part::Path => "[^/]*",
                    Part::Scheme | Part::Query => ".*",
                });
            }
            Tok::Star2 => {
                flush(&mut lit, &mut re)?;
                re.push_str(".*");
            }
        }
    }
    flush(&mut lit, &mut re)?;
    re.push_str(")$");
    RegexBuilder::new(&re)
        .size_limit(SIZE_LIMIT)
        .build()
        .map_err(|e| e.to_string())
}

/// Bring literal text to the form it has in a canonical URL.
fn literal(s: &str, part: Part) -> std::result::Result<String, String> {
    match part {
        Part::Scheme => Ok(s.to_ascii_lowercase()),
        Part::Host => {
            let mut out = Vec::new();
            for label in s.split('.') {
                if label.is_ascii() {
                    out.push(label.to_ascii_lowercase());
                } else {
                    out.push(
                        idna::domain_to_ascii(label)
                            .map_err(|_| format!("host label {label:?} is not a valid name"))?,
                    );
                }
            }
            Ok(out.join("."))
        }
        Part::Path | Part::Query => {
            let mut enc = String::with_capacity(s.len());
            for c in s.chars() {
                let encode = !c.is_ascii()
                    || c.is_ascii_control()
                    || matches!(c, ' ' | '"' | '#' | '<' | '>')
                    || (part == Part::Path && matches!(c, '`' | '{' | '}'))
                    || (part == Part::Query && c == '\'');
                if encode {
                    let mut b = [0u8; 4];
                    for byte in c.encode_utf8(&mut b).bytes() {
                        enc.push_str(&format!("%{byte:02X}"));
                    }
                } else {
                    enc.push(c);
                }
            }
            Ok(normalise_escapes(&enc))
        }
    }
}
