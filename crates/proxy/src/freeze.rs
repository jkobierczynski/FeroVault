// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Clock freezing for replayed pages: `Date` starts at the capture time and
//! `Math.random` is seeded from it (DESIGN.md, making replay reliable).

/// The script body (without the `<script>` tags). `Date` runs from `t`
/// (milliseconds since the Unix epoch) at normal speed, so timers and
/// animations still work.
pub fn script(t: i64) -> String {
    let seed = t.rem_euclid(2_147_483_647);
    format!(
        "(()=>{{const T={t},p0=performance.now(),D=Date;\
class F extends D{{constructor(...a){{if(a.length)super(...a);else super(T+performance.now()-p0)}}\
static now(){{return Math.floor(T+performance.now()-p0)}}}}\
window.Date=F;let s={seed};Math.random=()=>{{s|=0;s=s+0x6D2B79F5|0;let x=Math.imul(s^s>>>15,1|s);\
x=x+Math.imul(x^x>>>7,61|x)^x;return((x^x>>>14)>>>0)/4294967296}}}})();"
    )
}

/// The CSP source for `script`: `'sha256-…'`.
pub fn csp_source(script: &str) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, script.as_bytes());
    format!("'sha256-{}'", base64(d.as_ref()))
}

/// Insert `<script>…</script>` before the page's own scripts: after the
/// opening `<head>` tag, else after `<html>`, else after the doctype, else
/// at the start. Never before the doctype, which would change the
/// rendering mode.
pub fn inject(html: &[u8], script: &str) -> Vec<u8> {
    let tag = format!("<script>{script}</script>");
    let lower: Vec<u8> = html
        .iter()
        .take(64 << 10)
        .map(u8::to_ascii_lowercase)
        .collect();
    let after = |needle: &[u8]| -> Option<usize> {
        let start = find(&lower, needle)?;
        // The tag name must end here: `<head>` or `<head ` but not `<header`.
        let next = *lower.get(start + needle.len())?;
        if next != b'>' && !next.is_ascii_whitespace() && next != b'/' {
            return None;
        }
        let end = lower[start..].iter().position(|b| *b == b'>')?;
        Some(start + end + 1)
    };
    let at = after(b"<head")
        .or_else(|| after(b"<html"))
        .or_else(|| after(b"<!doctype"))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(html.len() + tag.len());
    out.extend_from_slice(&html[..at]);
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(&html[at..]);
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A Content-Security-Policy value that also allows the script with hash
/// `source`. The policy is never removed or weakened:
///
/// - The directive that governs inline scripts is `script-src-elem`, else
///   `script-src`, else `default-src`. Without any of them inline scripts
///   are allowed and nothing changes.
/// - If that directive allows `'unsafe-inline'` without any nonce or hash,
///   nothing changes: adding a hash would switch `'unsafe-inline'` off.
/// - `'none'` is replaced by the hash, since it cannot be combined.
/// - Only `default-src` present: a `script-src` is added with its sources
///   plus the hash.
///
/// A header can hold several policies separated by commas; each is patched.
pub fn patch_csp(value: &str, source: &str) -> String {
    value
        .split(',')
        .map(|policy| patch_policy(policy.trim(), source))
        .collect::<Vec<_>>()
        .join(", ")
}

fn patch_policy(policy: &str, source: &str) -> String {
    let mut dirs: Vec<(String, Vec<String>)> = policy
        .split(';')
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(|d| {
            let mut parts = d.split_ascii_whitespace();
            let name = parts.next().unwrap_or("").to_ascii_lowercase();
            (name, parts.map(str::to_owned).collect())
        })
        .collect();
    let idx = ["script-src-elem", "script-src"]
        .iter()
        .find_map(|n| dirs.iter().position(|(d, _)| d == n));
    let (i, inherited) = match idx {
        Some(i) => (i, false),
        None => match dirs.iter().position(|(d, _)| d == "default-src") {
            Some(i) => (i, true),
            None => return policy.to_owned(),
        },
    };
    let mut sources = dirs[i].1.clone();
    let lower: Vec<String> = sources.iter().map(|s| s.to_ascii_lowercase()).collect();
    let has_unsafe_inline = lower.iter().any(|s| s == "'unsafe-inline'");
    let has_nonce_or_hash = lower
        .iter()
        .any(|s| s.starts_with("'nonce-") || s.starts_with("'sha") || s == "'strict-dynamic'");
    if has_unsafe_inline && !has_nonce_or_hash {
        return policy.to_owned();
    }
    sources.retain(|s| !s.eq_ignore_ascii_case("'none'"));
    sources.push(source.to_owned());
    if inherited {
        dirs.push(("script-src".to_owned(), sources));
    } else {
        dirs[i].1 = sources;
    }
    dirs.iter()
        .map(|(d, s)| {
            if s.is_empty() {
                d.clone()
            } else {
                format!("{d} {}", s.join(" "))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injection_point() {
        let s = "X";
        assert_eq!(
            inject(b"<!DOCTYPE html><html><head><title>t</title>", s),
            b"<!DOCTYPE html><html><head><script>X</script><title>t</title>"
        );
        assert_eq!(
            inject(b"<!doctype html><HEAD lang=en>a", s),
            b"<!doctype html><HEAD lang=en><script>X</script>a"
        );
        assert_eq!(
            inject(b"<!doctype html><header>a", s),
            b"<!doctype html><script>X</script><header>a"
        );
        assert_eq!(
            inject(b"<html><body>a", s),
            b"<html><script>X</script><body>a"
        );
        assert_eq!(inject(b"plain", s), b"<script>X</script>plain");
    }

    #[test]
    fn csp_is_extended_never_removed() {
        let h = "'sha256-AAA='";
        assert_eq!(
            patch_csp("default-src 'self'", h),
            "default-src 'self'; script-src 'self' 'sha256-AAA='"
        );
        assert_eq!(
            patch_csp("script-src 'self' https://cdn.example; img-src *", h),
            "script-src 'self' https://cdn.example 'sha256-AAA='; img-src *"
        );
        assert_eq!(
            patch_csp("script-src 'none'", h),
            "script-src 'sha256-AAA='"
        );
        assert_eq!(
            patch_csp("script-src 'unsafe-inline'", h),
            "script-src 'unsafe-inline'"
        );
        assert_eq!(
            patch_csp("script-src 'unsafe-inline' 'nonce-abc'", h),
            "script-src 'unsafe-inline' 'nonce-abc' 'sha256-AAA='"
        );
        assert_eq!(
            patch_csp("script-src 'self'; script-src-elem 'self'", h),
            "script-src 'self'; script-src-elem 'self' 'sha256-AAA='"
        );
        assert_eq!(patch_csp("img-src *", h), "img-src *");
        assert_eq!(
            patch_csp("default-src 'self', script-src 'none'", h),
            "default-src 'self'; script-src 'self' 'sha256-AAA=', script-src 'sha256-AAA='"
        );
    }

    #[test]
    fn hash_matches_the_script() {
        // printf '%s' "alert(1)" | openssl dgst -sha256 -binary | base64
        assert_eq!(
            csp_source("alert(1)"),
            "'sha256-bhHHL3z2vDgxUt0W3dWQOrprscmda2Y5pLsLg4GF+pI='"
        );
        assert!(script(1_700_000_000_000).contains("const T=1700000000000"));
    }
}
