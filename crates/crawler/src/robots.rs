// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! robots.txt as in RFC 9309.
//!
//! - The groups for our product token are used, else the `*` groups.
//!   Several matching groups are merged.
//! - The longest matching `allow` or `disallow` path wins. On a tie
//!   `allow` wins. `*` matches any run of characters, and `$` at the end
//!   anchors the pattern.
//! - `/robots.txt` itself is always allowed.
//! - `crawl-delay` (not in the RFC, but common) is read from the same
//!   group.

use std::time::Duration;

/// Only this much of a robots.txt is read (RFC 9309 asks for at least
/// 500 KiB).
pub const MAX_LEN: usize = 512 << 10;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    allow: bool,
    pattern: String,
}

/// The rules that apply to us on one host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Robots {
    rules: Vec<Rule>,
    /// The `crawl-delay` of our group.
    pub crawl_delay: Option<Duration>,
    /// Nothing may be fetched (robots.txt could not be read).
    disallow_all: bool,
}

#[derive(Default)]
struct Group {
    agents: Vec<String>,
    rules: Vec<Rule>,
    delay: Option<Duration>,
}

impl Robots {
    /// Everything allowed (no robots.txt, or it answered 4xx).
    pub fn allow_all() -> Self {
        Self::default()
    }

    /// Nothing allowed (robots.txt unreachable, RFC 9309 section 2.3.1.4).
    pub fn disallow_all() -> Self {
        Self {
            disallow_all: true,
            ..Self::default()
        }
    }

    /// Parse a robots.txt for the product token `agent` (for example
    /// `FeroVault`).
    pub fn parse(text: &str, agent: &str) -> Self {
        let text = &text[..floor_char_boundary(text, MAX_LEN)];
        let agent = agent.to_ascii_lowercase();
        let mut groups: Vec<Group> = Vec::new();
        let mut in_agents = false;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "user-agent" => {
                    if !in_agents {
                        groups.push(Group::default());
                    }
                    in_agents = true;
                    if let Some(g) = groups.last_mut() {
                        g.agents.push(value.to_ascii_lowercase());
                    }
                }
                "allow" | "disallow" => {
                    in_agents = false;
                    // An empty disallow allows everything: no rule.
                    if value.is_empty() {
                        continue;
                    }
                    if let Some(g) = groups.last_mut() {
                        g.rules.push(Rule {
                            allow: key == "allow",
                            pattern: encode(value),
                        });
                    }
                }
                "crawl-delay" => {
                    in_agents = false;
                    if let (Some(g), Ok(secs)) = (groups.last_mut(), value.parse::<f64>())
                        && secs.is_finite()
                        && secs >= 0.0
                    {
                        g.delay = Some(Duration::from_secs_f64(secs.min(86_400.0)));
                    }
                }
                // Sitemap and unknown lines do not end a group's agent list
                // in the RFC's grammar, but they are not agents either.
                _ => {}
            }
        }
        let ours = |g: &&Group| g.agents.iter().any(|a| token_matches(a, &agent));
        let mut chosen: Vec<&Group> = groups.iter().filter(ours).collect();
        if chosen.is_empty() {
            chosen = groups
                .iter()
                .filter(|g| g.agents.iter().any(|a| a == "*"))
                .collect();
        }
        Self {
            rules: chosen.iter().flat_map(|g| g.rules.clone()).collect(),
            crawl_delay: chosen.iter().filter_map(|g| g.delay).max(),
            disallow_all: false,
        }
    }

    /// Whether `path` (path and query, starting with `/`) may be fetched.
    pub fn allowed(&self, path: &str) -> bool {
        if path == "/robots.txt" {
            return true;
        }
        if self.disallow_all {
            return false;
        }
        let path = encode(path);
        let mut best: Option<(usize, bool)> = None;
        for r in &self.rules {
            if matches(&r.pattern, &path) {
                let len = r.pattern.len();
                best = match best {
                    Some((l, a)) if l > len || (l == len && a) => Some((l, a)),
                    _ => Some((len, r.allow)),
                };
            }
        }
        best.is_none_or(|(_, allow)| allow)
    }
}

/// A `user-agent` value names us if its product token (up to `/` or a
/// space) equals ours, without case.
fn token_matches(value: &str, agent: &str) -> bool {
    let token = value
        .split(|c: char| c == '/' || c.is_whitespace())
        .next()
        .unwrap_or("");
    token == agent
}

/// Percent-encode bytes outside printable ASCII, so patterns and paths
/// compare the same way; `%xx` escapes are upper-cased.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%'
            && b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
            && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
        {
            out.push('%');
            out.push((b[i + 1] as char).to_ascii_uppercase());
            out.push((b[i + 2] as char).to_ascii_uppercase());
            i += 3;
            continue;
        }
        if c.is_ascii_graphic() {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
        i += 1;
    }
    out
}

/// `*` matches any run, `$` at the end anchors; otherwise a prefix match.
fn matches(pattern: &str, path: &str) -> bool {
    let (pattern, anchored) = match pattern.strip_suffix('$') {
        Some(p) => (p, true),
        None => (pattern, false),
    };
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            if !path.starts_with(part) {
                return false;
            }
            pos = part.len();
            continue;
        }
        let last = i == parts.len() - 1;
        if last && anchored {
            // The last piece must end the path, after pos.
            return path.len() >= pos + part.len() && path.ends_with(part);
        }
        match path[pos..].find(part) {
            Some(at) => pos += at + part.len(),
            None => return false,
        }
    }
    !anchored || pos == path.len()
}

fn floor_char_boundary(s: &str, at: usize) -> usize {
    if at >= s.len() {
        return s.len();
    }
    let mut i = at;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = "FeroVault";

    #[test]
    fn rfc_examples() {
        let r = Robots::parse(
            "User-Agent: *\nDisallow: *.gif$\nDisallow: /example/\nAllow: /publications/\n\n\
             User-Agent: foobot\nDisallow:/\nAllow:/example/page.html\nAllow:/example/allowed.gif\n",
            AGENT,
        );
        assert!(!r.allowed("/x/y.gif"));
        assert!(r.allowed("/x/y.gif?q"));
        assert!(!r.allowed("/example/z"));
        assert!(r.allowed("/publications/a"));
        assert!(r.allowed("/other"));
        let foo = Robots::parse(
            "User-Agent: foobot\nDisallow:/\nAllow:/example/page.html\n",
            "FooBot",
        );
        assert!(!foo.allowed("/x"));
        assert!(foo.allowed("/example/page.html"));
    }

    #[test]
    fn our_group_wins_and_groups_merge() {
        let txt = "user-agent: *\ndisallow: /\n\nuser-agent: ferovault/1.0\ndisallow: /private\n\nuser-agent: other\nuser-agent: FeroVault\ndisallow: /tmp\ncrawl-delay: 2.5\n";
        let r = Robots::parse(txt, AGENT);
        assert!(r.allowed("/"));
        assert!(!r.allowed("/private/x"));
        assert!(!r.allowed("/tmp"));
        assert_eq!(r.crawl_delay, Some(Duration::from_millis(2500)));
        // A token that only starts with ours is not ours.
        let r = Robots::parse("user-agent: ferovaultbot\ndisallow: /\n", AGENT);
        assert!(r.allowed("/"));
    }

    #[test]
    fn longest_match_and_ties() {
        let r = Robots::parse(
            "user-agent: *\ndisallow: /a\nallow: /a/b\ndisallow: /a/b/c\nallow: /x\ndisallow: /x\n",
            AGENT,
        );
        assert!(!r.allowed("/a"));
        assert!(r.allowed("/a/b"));
        assert!(!r.allowed("/a/b/c/d"));
        assert!(r.allowed("/x"), "allow wins a tie");
    }

    #[test]
    fn wildcards_encoding_and_specials() {
        let r = Robots::parse(
            "user-agent: *\ndisallow: /*/private/*.html$\ndisallow: /caf\u{e9}\ndisallow: /q?*sort=\n",
            AGENT,
        );
        assert!(!r.allowed("/a/private/x.html"));
        assert!(r.allowed("/a/private/x.html?y"));
        assert!(r.allowed("/private/x.html"));
        assert!(!r.allowed("/caf%c3%a9/menu"));
        assert!(!r.allowed("/q?a=1&sort=2"));
        assert!(Robots::disallow_all().allowed("/robots.txt"));
        assert!(!Robots::disallow_all().allowed("/"));
        assert!(Robots::allow_all().allowed("/anything"));
        // An empty disallow is no rule; comments are ignored.
        let r = Robots::parse("user-agent: * # all\ndisallow:\n", AGENT);
        assert!(r.allowed("/x"));
    }
}
