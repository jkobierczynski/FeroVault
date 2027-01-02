// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The server's config file (TOML).
//!
//! ```toml
//! # Where the archive, the CA certificate and key, and the admin token live.
//! data_dir = "/var/lib/ferovault"
//! # The secret that decrypts the CA key; must be outside data_dir.
//! ca_secret = "/var/lib/ferovault-secret/ca.secret"
//! # The archive rules. Without this line, or while the file does not
//! # exist, nothing is archived.
//! rules = "/etc/ferovault/rules.toml"
//! # Hosts never decrypted, whatever the rules say.
//! never_intercept = ["bank.example", "*.health.example"]
//!
//! [proxy]
//! listen = "127.0.0.1:8080"
//! # Start the proxy with the server. It can be started and stopped
//! # through the admin API while the server runs.
//! start = true
//! # live, live-with-fallback, archive-first or offline.
//! mode = "live"
//!
//! [api]
//! # The local door: plain HTTP with the admin token; loopback only.
//! listen = "127.0.0.1:8737"
//! # The remote door for paired devices: HTTPS on a private address.
//! # Off without this line.
//! remote = "192.168.1.10:8738"
//! # Host names the remote door's certificate also names.
//! names = ["vault.lan"]
//!
//! [store]
//! # Free space to leave on the data folder's volume: recording stops
//! # before the volume has less. A size ("20GB"), a share ("5%") or "off".
//! reserve = "5%"
//! ```

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The default proxy address.
pub const DEFAULT_PROXY: &str = "127.0.0.1:8080";
/// The default admin API address.
pub const DEFAULT_API: &str = "127.0.0.1:8737";

/// A whole config file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The data folder: store, CA certificate and key, admin token.
    pub data_dir: PathBuf,
    /// The file with the secret that decrypts the CA key. It must be
    /// outside `data_dir`, so a copy of the data folder has no usable key.
    pub ca_secret: PathBuf,
    /// The archive rules file. Missing: nothing is archived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<PathBuf>,
    /// URL patterns of hosts never decrypted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub never_intercept: Vec<String>,
    /// A log file. Without it the server logs to standard error (the
    /// journal, or launchd's log file); as a Windows service it logs to
    /// `<data_dir>/server.log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file: Option<PathBuf>,
    /// The proxy.
    #[serde(default)]
    pub proxy: ProxySection,
    /// The admin API.
    #[serde(default)]
    pub api: ApiSection,
    /// The store.
    #[serde(default)]
    pub store: StoreSection,
}

/// `[store]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSection {
    /// The free-space reserve: a size, a share of the volume, or "off".
    #[serde(default = "default_reserve")]
    pub reserve: String,
}

impl Default for StoreSection {
    fn default() -> Self {
        Self {
            reserve: default_reserve(),
        }
    }
}

/// The default reserve.
pub const DEFAULT_RESERVE: &str = "5%";

fn default_reserve() -> String {
    DEFAULT_RESERVE.into()
}

impl StoreSection {
    /// The reserve, parsed.
    pub fn reserve(&self) -> Result<ferovault_store::space::Reserve, String> {
        use ferovault_store::space::Reserve;
        let t = self.reserve.trim();
        if t.eq_ignore_ascii_case("off") {
            return Ok(Reserve::Off);
        }
        if let Some(p) = t.strip_suffix('%') {
            return match p.trim().parse::<f64>() {
                Ok(p) if (0.0..=50.0).contains(&p) => Ok(Reserve::Percent(p)),
                _ => Err(format!("store.reserve {t:?}: a share must be 0% to 50%")),
            };
        }
        t.parse::<ferovault_rules::units::Size>()
            .map(|s| Reserve::Bytes(s.0))
            .map_err(|e| format!("store.reserve: {e}, a share such as \"5%\", or \"off\""))
    }
}

/// `[proxy]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySection {
    /// Where the proxy listens.
    #[serde(default = "default_proxy")]
    pub listen: SocketAddr,
    /// Start the proxy with the server.
    #[serde(default = "yes")]
    pub start: bool,
    /// The mode at start.
    #[serde(default)]
    pub mode: StartMode,
}

impl Default for ProxySection {
    fn default() -> Self {
        Self {
            listen: default_proxy(),
            start: true,
            mode: StartMode::Live,
        }
    }
}

/// `[api]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSection {
    /// The local door: plain HTTP with the admin token, loopback only.
    #[serde(default = "default_api")]
    pub listen: SocketAddr,
    /// The remote door for paired devices: HTTPS on a loopback or private
    /// address. Off when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<SocketAddr>,
    /// Host names the remote door's certificate names, besides its address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

impl Default for ApiSection {
    fn default() -> Self {
        Self {
            listen: default_api(),
            remote: None,
            names: Vec::new(),
        }
    }
}

/// The proxy mode a server starts in. Time travel is set through the API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StartMode {
    /// Live.
    #[default]
    Live,
    /// Live with fallback.
    LiveWithFallback,
    /// Archive first.
    ArchiveFirst,
    /// Offline.
    Offline,
}

impl From<StartMode> for ferovault_api::Mode {
    fn from(m: StartMode) -> Self {
        match m {
            StartMode::Live => Self::Live,
            StartMode::LiveWithFallback => Self::LiveWithFallback,
            StartMode::ArchiveFirst => Self::ArchiveFirst,
            StartMode::Offline => Self::Offline,
        }
    }
}

fn default_proxy() -> SocketAddr {
    DEFAULT_PROXY.parse().expect("valid default")
}

fn default_api() -> SocketAddr {
    DEFAULT_API.parse().expect("valid default")
}

fn yes() -> bool {
    true
}

/// A system-wide server (a service) or one for the current user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Installed for the whole machine.
    System,
    /// For the current user.
    User,
}

/// Where a scope keeps its config and data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Places {
    /// The config file.
    pub config: PathBuf,
    /// The data folder.
    pub data_dir: PathBuf,
    /// The CA secret.
    pub ca_secret: PathBuf,
    /// The rules file.
    pub rules: PathBuf,
}

impl Places {
    /// The default places for a scope on this system. `None` when the
    /// user's home or profile folder is unknown.
    pub fn default_for(scope: Scope) -> Option<Self> {
        let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
        if cfg!(windows) {
            let base = match scope {
                Scope::System => env("ProgramData")
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
                    .join("FeroVault"),
                Scope::User => env("LOCALAPPDATA")?.join("FeroVault"),
            };
            Some(Self {
                config: base.join("ferovault.toml"),
                data_dir: base.join("data"),
                ca_secret: base.join("secret").join("ca.secret"),
                rules: base.join("rules.toml"),
            })
        } else if cfg!(target_os = "macos") {
            let base = match scope {
                Scope::System => PathBuf::from("/Library/Application Support/FeroVault"),
                Scope::User => env("HOME")?.join("Library/Application Support/FeroVault"),
            };
            Some(Self {
                config: base.join("ferovault.toml"),
                data_dir: base.join("data"),
                ca_secret: base.join("secret").join("ca.secret"),
                rules: base.join("rules.toml"),
            })
        } else {
            match scope {
                Scope::System => Some(Self {
                    config: PathBuf::from("/etc/ferovault/ferovault.toml"),
                    data_dir: PathBuf::from("/var/lib/ferovault"),
                    ca_secret: PathBuf::from("/var/lib/ferovault-secret/ca.secret"),
                    rules: PathBuf::from("/etc/ferovault/rules.toml"),
                }),
                Scope::User => {
                    let home = env("HOME")?;
                    let config = env("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
                    let data = env("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
                    Some(Self {
                        config: config.join("ferovault/ferovault.toml"),
                        data_dir: data.join("ferovault"),
                        ca_secret: data.join("ferovault-secret/ca.secret"),
                        rules: config.join("ferovault/rules.toml"),
                    })
                }
            }
        }
    }

    /// A config for these places, with every other setting at its default.
    pub fn config(&self) -> Config {
        Config {
            data_dir: self.data_dir.clone(),
            ca_secret: self.ca_secret.clone(),
            rules: Some(self.rules.clone()),
            never_intercept: Vec::new(),
            log_file: None,
            proxy: ProxySection::default(),
            api: ApiSection::default(),
            store: StoreSection::default(),
        }
    }
}

impl Config {
    /// Read and check a config file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Parse and check a config; every problem is listed.
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        let problems = c.problems();
        if problems.is_empty() {
            Ok(c)
        } else {
            Err(problems.join("; "))
        }
    }

    /// The config as TOML.
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("a config serialises")
    }

    /// What is wrong with this config.
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        for (name, path) in [("data_dir", &self.data_dir), ("ca_secret", &self.ca_secret)] {
            if !path.is_absolute() {
                p.push(format!("{name} must be an absolute path"));
            }
        }
        if self.ca_secret.starts_with(&self.data_dir) {
            p.push("ca_secret must be outside data_dir".into());
        }
        if !self.api.listen.ip().is_loopback() {
            p.push(format!(
                "api.listen {} is not a loopback address; the local door listens \
                 on loopback only (paired devices use api.remote)",
                self.api.listen
            ));
        }
        if !is_local(self.proxy.listen.ip()) {
            p.push(format!(
                "proxy.listen {} is not a loopback or private address; an open \
                 proxy on a public address is found and abused quickly",
                self.proxy.listen
            ));
        }
        if let Err(e) = self.store.reserve() {
            p.push(e);
        }
        if let Some(r) = self.api.remote {
            if !is_local(r.ip()) {
                p.push(format!(
                    "api.remote {r} is not a loopback or private address; reach a \
                     server on the internet through a VPN"
                ));
            }
            if r == self.api.listen || r == self.proxy.listen {
                p.push(format!("api.remote {r} is also api.listen or proxy.listen"));
            }
        } else if !self.api.names.is_empty() {
            p.push("api.names needs api.remote".into());
        }
        for n in &self.api.names {
            let ok = !n.is_empty()
                && n.len() <= 253
                && n.split('.').all(|l| {
                    !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if !ok {
                p.push(format!("api.names {n:?} is not a host name"));
            }
        }
        if self.proxy.listen == self.api.listen {
            p.push("proxy.listen and api.listen are the same address".into());
        }
        for (i, s) in self.never_intercept.iter().enumerate() {
            if let Err(e) = ferovault_urlnorm::Pattern::parse(s) {
                p.push(format!("never_intercept[{i}] {s:?}: {e}"));
            }
        }
        p
    }
}

/// Loopback, or an address private to a site network: RFC 1918, shared
/// (RFC 6598), link-local, and IPv6 unique-local and link-local. The
/// unspecified address listens on every interface, so it is not local.
pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            v6.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> String {
        if cfg!(windows) {
            "data_dir = 'C:\\\\fv\\\\data'\nca_secret = 'C:\\\\fv\\\\secret\\\\ca.secret'\n".into()
        } else {
            "data_dir = '/fv/data'\nca_secret = '/fv/secret/ca.secret'\n".into()
        }
    }

    #[test]
    fn the_documented_example_loads() {
        let src = include_str!("config.rs");
        let block: String = src
            .lines()
            .skip_while(|l| !l.starts_with("//! ```toml"))
            .skip(1)
            .take_while(|l| !l.starts_with("//! ```"))
            .map(|l| format!("{}\n", l.trim_start_matches("//!").trim_start()))
            .collect();
        assert!(block.contains("[proxy]"));
        if cfg!(windows) {
            // Unix paths are not absolute on Windows.
            let c: Config = toml::from_str(&block).unwrap();
            assert_eq!(c.proxy.mode, StartMode::Live);
        } else {
            let c = Config::parse(&block).unwrap();
            assert_eq!(c.api.listen, default_api());
            assert_eq!(c.never_intercept.len(), 2);
        }
    }

    #[test]
    fn the_design_example_loads() {
        let design = include_str!("../../../docs/DESIGN.md");
        let sec = design
            .split("### Server config and service")
            .nth(1)
            .unwrap();
        // Line by line: a Windows checkout may have CRLF line ends.
        let block: String = sec
            .lines()
            .skip_while(|l| !l.starts_with("```toml"))
            .skip(1)
            .take_while(|l| !l.starts_with("```"))
            .map(|l| format!("{}\n", l.trim_end()))
            .collect();
        let c: Config = toml::from_str(&block).unwrap();
        assert_eq!(c.proxy.listen, default_proxy());
        if !cfg!(windows) {
            assert!(c.problems().is_empty(), "{:?}", c.problems());
        }
        if cfg!(target_os = "linux") {
            let p = Places::default_for(Scope::System).unwrap().config();
            assert_eq!((p.data_dir, p.ca_secret), (c.data_dir, c.ca_secret));
        }
    }

    #[test]
    fn defaults_and_the_default_places_are_valid() {
        let c = Config::parse(&base()).unwrap();
        assert_eq!(c.proxy, ProxySection::default());
        assert_eq!(c.api, ApiSection::default());
        for scope in [Scope::System, Scope::User] {
            let p = Places::default_for(scope).unwrap();
            let c = p.config();
            assert!(c.problems().is_empty(), "{scope:?}: {:?}", c.problems());
            assert_eq!(Config::parse(&c.to_toml()).unwrap(), c);
        }
    }

    #[test]
    fn unsafe_addresses_and_paths_are_refused_all_at_once() {
        let bad = format!(
            "{}never_intercept = ['re:']\n[proxy]\nlisten = '0.0.0.0:8080'\n\
             [api]\nlisten = '192.168.1.5:8737'\n",
            base()
        );
        let e = Config::parse(&bad).unwrap_err();
        for part in [
            "api.listen 192.168.1.5:8737",
            "proxy.listen 0.0.0.0:8080",
            "never_intercept[0]",
        ] {
            assert!(e.contains(part), "{part} not in {e}");
        }
        let inside = if cfg!(windows) {
            "data_dir = 'C:\\\\fv'\nca_secret = 'C:\\\\fv\\\\ca.secret'\n"
        } else {
            "data_dir = '/fv'\nca_secret = '/fv/ca.secret'\n"
        };
        assert!(
            Config::parse(inside)
                .unwrap_err()
                .contains("outside data_dir")
        );
        assert!(
            Config::parse("data_dir = 'rel'\nca_secret = 'rel2'\n")
                .unwrap_err()
                .contains("absolute")
        );
        assert!(Config::parse(&format!("{}nope = 1\n", base())).is_err());
        for (api, ok) in [
            ("remote = '192.168.1.10:8738'\nnames = ['vault.lan']", true),
            ("remote = '127.0.0.1:8738'", true),
            ("remote = '[fd00::1]:8738'", true),
            ("remote = '0.0.0.0:8738'", false),
            ("remote = '203.0.113.5:8738'", false),
            ("remote = '127.0.0.1:8737'", false),
            ("names = ['vault.lan']", false),
            ("remote = '10.0.0.1:1'\nnames = ['bad name']", false),
        ] {
            let c = Config::parse(&format!("{}[api]\n{api}\n", base()));
            assert_eq!(c.is_ok(), ok, "{api}: {c:?}");
        }
        for (r, ok) in [
            ("5%", true),
            ("20GB", true),
            ("512MiB", true),
            ("off", true),
            ("60%", false),
            ("lots", false),
        ] {
            let c = Config::parse(&format!("{}[store]\nreserve = '{r}'\n", base()));
            assert_eq!(c.is_ok(), ok, "{r}: {c:?}");
        }
        assert!(Config::parse(&format!("{}[proxy]\nmode = 'time-travel'\n", base())).is_err());
        // Control: a private LAN proxy address is allowed.
        let lan = format!("{}[proxy]\nlisten = '192.168.1.5:8080'\n", base());
        assert!(Config::parse(&lan).is_ok());
    }

    #[test]
    fn local_addresses() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(is_local(a.parse().unwrap()), "{a}");
        }
        for a in [
            "0.0.0.0",
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "::",
            "2001:db8::1",
        ] {
            assert!(!is_local(a.parse().unwrap()), "{a}");
        }
    }
}
