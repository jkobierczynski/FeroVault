// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! What is removed before anything is stored: cookies, authorization
//! headers and password fields.

use ferovault_store::Header;
use hudsucker::hyper::HeaderMap;

/// Request headers never stored.
const REQUEST_DROP: &[&str] = &["cookie", "authorization", "proxy-authorization"];
/// Response headers never stored.
const RESPONSE_DROP: &[&str] = &["set-cookie", "set-cookie2"];

/// Cookie names that suggest a login session (lower case, substrings).
const SESSION_COOKIES: &[&str] = &["sess", "auth", "token", "login", "jwt", "sid"];

/// Request headers to store, and whether the request looked logged in: an
/// `Authorization` header, or a cookie whose name suggests a session.
pub fn request_headers(h: &HeaderMap) -> (Vec<Header>, bool) {
    let logged_in = h.contains_key("authorization")
        || h.get_all("cookie").iter().any(|v| {
            String::from_utf8_lossy(v.as_bytes()).split(';').any(|c| {
                let name = c
                    .split('=')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                SESSION_COOKIES.iter().any(|s| name.contains(s))
            })
        });
    (keep(h, REQUEST_DROP), logged_in)
}

/// Response headers to store.
pub fn response_headers(h: &HeaderMap) -> Vec<Header> {
    keep(h, RESPONSE_DROP)
}

fn keep(h: &HeaderMap, drop: &[&str]) -> Vec<Header> {
    h.iter()
        .filter(|(n, _)| !drop.contains(&n.as_str()))
        .map(|(n, v)| Header::new(n.as_str(), v.as_bytes()))
        .collect()
}

fn is_password_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("passw") || n.contains("passwd") || n == "pwd" || n.ends_with("_pwd") || n == "pass"
}

/// A request body with password fields removed. Returns the body to store
/// (None: store no body) and whether a password field was there.
///
/// Form and JSON bodies lose the fields; any other body that mentions a
/// password field name (multipart, for example) is not stored at all.
pub fn request_body(content_type: Option<&str>, body: &[u8]) -> (Option<Vec<u8>>, bool) {
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if ct.starts_with("application/x-www-form-urlencoded") {
        let text = String::from_utf8_lossy(body);
        let mut found = false;
        let kept: Vec<&str> = text
            .split('&')
            .filter(|pair| {
                let name = pair.split('=').next().unwrap_or("");
                let name = percent_decode(&name.replace('+', " "));
                let pw = is_password_field(&name);
                found |= pw;
                !pw
            })
            .collect();
        if !found {
            return (Some(body.to_vec()), false);
        }
        return (Some(kept.join("&").into_bytes()), true);
    }
    if ct.starts_with("application/json") || ct.contains("+json") {
        let text = String::from_utf8_lossy(body);
        if !mentions_password(&text) {
            return (Some(body.to_vec()), false);
        }
        // Without a JSON parser in this crate, a body that names a
        // password field is not stored. Login requests are rarely useful
        // offline.
        return (None, true);
    }
    let text = String::from_utf8_lossy(body);
    if mentions_password(&text) {
        return (None, true);
    }
    (Some(body.to_vec()), false)
}

fn mentions_password(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("passw") || t.contains("\"pwd\"") || t.contains("name=\"pwd\"")
}

fn percent_decode(s: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use hudsucker::hyper::header::HeaderValue;

    #[test]
    fn headers() {
        let mut h = HeaderMap::new();
        h.insert(
            "cookie",
            HeaderValue::from_static("consent=yes; theme=dark"),
        );
        h.insert("authorization", HeaderValue::from_static("Bearer x"));
        h.insert("accept", HeaderValue::from_static("text/html"));
        let (kept, logged_in) = request_headers(&h);
        assert_eq!(
            kept.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(),
            ["accept"]
        );
        assert!(logged_in);
        h.remove("authorization");
        assert!(!request_headers(&h).1, "consent cookies are not a login");
        h.insert(
            "cookie",
            HeaderValue::from_static("consent=yes; PHPSESSID=abc"),
        );
        assert!(request_headers(&h).1);

        let mut r = HeaderMap::new();
        r.append("set-cookie", HeaderValue::from_static("a=b"));
        r.append("set-cookie", HeaderValue::from_static("c=d"));
        r.insert("content-type", HeaderValue::from_static("text/html"));
        let kept = response_headers(&r);
        assert_eq!(
            kept.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(),
            ["content-type"]
        );
    }

    #[test]
    fn password_fields() {
        let form = Some("application/x-www-form-urlencoded; charset=UTF-8");
        assert_eq!(
            request_body(form, b"user=jo&password=s3cret&remember=1"),
            (Some(b"user=jo&remember=1".to_vec()), true)
        );
        assert_eq!(
            request_body(form, b"user=jo&pass%77ord=x&new_passwd=y&pwd=z"),
            (Some(b"user=jo".to_vec()), true)
        );
        assert_eq!(
            request_body(form, b"q=passport"),
            (Some(b"q=passport".to_vec()), false)
        );
        let json = Some("application/json");
        assert_eq!(
            request_body(json, br#"{"user":"jo","password":"x"}"#),
            (None, true)
        );
        assert_eq!(
            request_body(json, br#"{"q":1}"#),
            (Some(br#"{"q":1}"#.to_vec()), false)
        );
        let mp = Some("multipart/form-data; boundary=x");
        assert_eq!(
            request_body(
                mp,
                b"--x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nx\r\n--x--"
            ),
            (None, true)
        );
        assert_eq!(
            request_body(None, b"plain"),
            (Some(b"plain".to_vec()), false)
        );
    }
}
