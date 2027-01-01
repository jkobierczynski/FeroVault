// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Private network addresses, which the crawler refuses unless a rule
//! allows them (DESIGN.md, Stored data): a hostile page must not make the
//! crawler reach your internal systems.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// Loopback, private (RFC 1918), shared (100.64/10), link-local,
/// unspecified, broadcast, multicast, and their IPv6 counterparts (unique
/// local fc00::/7, link-local fe80::/10, IPv4-mapped).
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return private_v4(v4);
            }
            let s = v6.segments();
            v6 == Ipv6Addr::LOCALHOST
                || v6 == Ipv6Addr::UNSPECIFIED
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xff00) == 0xff00
        }
    }
}

fn private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

/// Whether the URL's host is, or resolves to, a private address. A name
/// that does not resolve counts as private: it cannot be checked.
pub async fn resolves_private(url: &Url) -> bool {
    let port = url.port_or_known_default().unwrap_or(443);
    match url.host() {
        Some(Host::Ipv4(a)) => is_private(IpAddr::V4(a)),
        Some(Host::Ipv6(a)) => is_private(IpAddr::V6(a)),
        Some(Host::Domain(d)) => {
            if d.eq_ignore_ascii_case("localhost") || d.to_ascii_lowercase().ends_with(".localhost")
            {
                return true;
            }
            match tokio::net::lookup_host((d, port)).await {
                Ok(addrs) => {
                    let addrs: Vec<_> = addrs.collect();
                    addrs.is_empty() || addrs.iter().any(|a| is_private(a.ip()))
                }
                Err(_) => true,
            }
        }
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        for p in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.0.1",
            "ff02::1",
        ] {
            assert!(is_private(p.parse().unwrap()), "{p}");
        }
        for p in [
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "2001:db8::1",
            "2606:4700::1111",
        ] {
            assert!(!is_private(p.parse().unwrap()), "{p}");
        }
    }

    #[tokio::test]
    async fn hosts() {
        for u in [
            "https://localhost:8443/",
            "https://127.0.0.1/",
            "http://[::1]/",
            "https://a.localhost/",
        ] {
            assert!(resolves_private(&Url::parse(u).unwrap()).await, "{u}");
        }
        assert!(!resolves_private(&Url::parse("https://8.8.8.8/").unwrap()).await);
    }
}
