// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Lookup keys for the replay tiers.

use ferovault_store::Hash;
use ferovault_urlnorm::{CanonicalUrl, ParamLists};

use crate::config::SiteRule;

/// Exact tier: method, canonical URL and the body's hash.
pub fn exact(method: &str, url: &CanonicalUrl, body: Option<&[u8]>) -> String {
    format!("{method} {} {}", url.as_str(), body_hash(body))
}

/// Normalised tier: method, normalised URL and the normalised body.
pub fn normalised(
    method: &str,
    url: &CanonicalUrl,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    params: &ParamLists,
) -> String {
    let n = url.normalised(params);
    let b = body.map(|b| normalise_body(content_type, b, params, &[]));
    format!("{method} {} {}", n.as_str(), body_hash(b.as_deref()))
}

/// Per-site tier: like normalised, with the rule's parameters and JSON keys
/// removed, or the body ignored.
pub fn site(
    rule: &SiteRule,
    method: &str,
    url: &CanonicalUrl,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    params: &ParamLists,
) -> String {
    let n = url.normalised(params);
    let u = drop_params(&n, &rule.ignore_params);
    let b = if rule.ignore_body {
        None
    } else {
        body.map(|b| normalise_body(content_type, b, params, &rule.ignore_json_keys))
    };
    format!("{method} {u} {}", body_hash(b.as_deref()))
}

fn body_hash(b: Option<&[u8]>) -> String {
    match b {
        None | Some([]) => "-".into(),
        Some(b) => Hash::of(b).to_hex(),
    }
}

/// The URL with query parameters named in `names` removed.
fn drop_params(u: &CanonicalUrl, names: &[String]) -> String {
    let Some(q) = u.query() else {
        return u.as_str().to_owned();
    };
    let base = &u.as_str()[..u.as_str().len() - q.len() - 1];
    let kept: Vec<&str> = q
        .split('&')
        .filter(|p| {
            let k = p.split('=').next().unwrap_or("");
            let k = decode(k);
            !names.iter().any(|n| n.eq_ignore_ascii_case(&k))
        })
        .collect();
    if kept.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

/// A form body is sorted by key without tracking parameters and
/// cache-busters; a JSON body is re-serialised with sorted keys (and
/// without `drop_keys`, at any depth). Other bodies are left as they are.
pub fn normalise_body(
    content_type: Option<&str>,
    body: &[u8],
    params: &ParamLists,
    drop_keys: &[String],
) -> Vec<u8> {
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if ct.starts_with("application/x-www-form-urlencoded") {
        let text = String::from_utf8_lossy(body);
        let mut pairs: Vec<(String, &str)> = text
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let k = p.split_once('=').map(|x| x.0).unwrap_or(p);
                (decode(&k.replace('+', " ")), p)
            })
            .filter(|(k, p)| {
                let v = p.split_once('=').map(|x| x.1).unwrap_or("");
                params.classify(k, &decode(v)).is_none()
                    && !drop_keys.iter().any(|d| d.eq_ignore_ascii_case(k))
            })
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        return pairs
            .iter()
            .map(|(_, p)| *p)
            .collect::<Vec<_>>()
            .join("&")
            .into_bytes();
    }
    if (ct.starts_with("application/json") || ct.contains("+json") || ct.starts_with("text/plain"))
        && let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(body)
    {
        strip_keys(&mut v, drop_keys);
        // serde_json's map is sorted by key.
        return serde_json::to_vec(&v).unwrap_or_else(|_| body.to_vec());
    }
    body.to_vec()
}

fn strip_keys(v: &mut serde_json::Value, keys: &[String]) {
    match v {
        serde_json::Value::Object(m) => {
            m.retain(|k, _| !keys.iter().any(|d| d == k));
            for x in m.values_mut() {
                strip_keys(x, keys);
            }
        }
        serde_json::Value::Array(a) => {
            for x in a {
                strip_keys(x, keys);
            }
        }
        _ => {}
    }
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The URL with every run of digits replaced by `#`, and the numbers.
/// Image variants share the skeleton and differ only in the numbers.
pub fn skeleton(url: &str) -> (String, Vec<u64>) {
    let mut s = String::with_capacity(url.len());
    let mut nums = Vec::new();
    let mut cur: Option<u64> = None;
    for c in url.chars() {
        if let Some(d) = c.to_digit(10) {
            cur = Some(
                cur.unwrap_or(0)
                    .saturating_mul(10)
                    .saturating_add(u64::from(d)),
            );
        } else {
            if let Some(n) = cur.take() {
                s.push('#');
                nums.push(n);
            }
            s.push(c);
        }
    }
    if let Some(n) = cur {
        s.push('#');
        nums.push(n);
    }
    (s, nums)
}

/// How well a recorded image variant fits the one asked for: lower is
/// better. The first number that differs is taken as the size: the
/// closest at or above the asked size wins, then the largest below it.
pub fn variant_score(want: &[u64], have: &[u64]) -> Option<(u8, u64)> {
    if want.len() != have.len() {
        return None;
    }
    let i = want.iter().zip(have).position(|(a, b)| a != b)?;
    Some(if have[i] >= want[i] {
        (0, have[i] - want[i])
    } else {
        (1, want[i] - have[i])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferovault_urlnorm::canonical;

    #[test]
    fn form_and_json_bodies() {
        let p = ParamLists::default();
        let f = Some("application/x-www-form-urlencoded");
        assert_eq!(
            normalise_body(f, b"b=2&a=1&utm_source=x&_=1700000000000", &p, &[]),
            b"a=1&b=2"
        );
        let j = Some("application/json");
        assert_eq!(
            normalise_body(j, br#"{"b":1,"a":{"t":5,"z":2}}"#, &p, &[]),
            br#"{"a":{"t":5,"z":2},"b":1}"#
        );
        assert_eq!(
            normalise_body(j, br#"{"b":1,"a":{"t":5,"z":2}}"#, &p, &["t".into()]),
            br#"{"a":{"z":2},"b":1}"#
        );
        assert_eq!(normalise_body(j, b"not json", &p, &[]), b"not json");
        assert_eq!(normalise_body(None, b"raw", &p, &[]), b"raw");
    }

    #[test]
    fn keys_ignore_what_each_tier_ignores() {
        let p = ParamLists::default();
        let a = canonical("https://e.example/s?q=1&utm_source=x").unwrap();
        let b = canonical("https://e.example/s?q=1").unwrap();
        assert_ne!(exact("GET", &a, None), exact("GET", &b, None));
        assert_eq!(
            normalised("GET", &a, None, None, &p),
            normalised("GET", &b, None, None, &p)
        );
        let rule = SiteRule {
            ignore_params: vec!["sid".into()],
            ..SiteRule::new(ferovault_urlnorm::Pattern::parse("e.example").unwrap())
        };
        let c = canonical("https://e.example/s?sid=77&q=1").unwrap();
        assert_ne!(
            normalised("GET", &c, None, None, &p),
            normalised("GET", &b, None, None, &p)
        );
        assert_eq!(
            site(&rule, "GET", &c, None, None, &p),
            site(&rule, "GET", &b, None, None, &p)
        );
        let d = canonical("https://e.example/s?sid=1").unwrap();
        assert_eq!(
            drop_params(&d.normalised(&p), &rule.ignore_params),
            "https://e.example/s"
        );
    }

    #[test]
    fn image_variants() {
        let (s1, n1) = skeleton("https://cdn.example/img/photo-800x600.jpg?w=800");
        let (s2, n2) = skeleton("https://cdn.example/img/photo-400x300.jpg?w=400");
        assert_eq!(s1, s2);
        assert_eq!(n1, [800, 600, 800]);
        assert_eq!(variant_score(&n2, &n1), Some((0, 400)));
        assert_eq!(variant_score(&n1, &n2), Some((1, 400)));
        assert_eq!(variant_score(&n1, &n1), None);
        assert_eq!(variant_score(&[1], &[1, 2]), None);
    }
}
