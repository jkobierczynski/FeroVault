// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The rule file, as written. Unknown keys are refused, so a typo is an
//! error instead of a setting that silently does nothing.
//!
//! ```toml
//! quota         = "500GB"                    # whole server
//! never_archive = ["**/logout*", "bank.example"]
//!
//! [[collection]]
//! name  = "security"
//! quota = "50GB"
//! retain.keep = "changed-only"
//!
//! [[rule]]
//! name       = "Vendor advisories"
//! collection = "security"
//! include    = ["https://*.example.com/advisories/**"]
//! exclude    = ["**/login*", "**?*sort=*"]
//!
//! [rule.criteria]
//! content_type = ["text/html", "application/pdf", "image/*"]
//! max_size     = "50MB"
//! status       = [200]
//! language     = ["en", "nl"]
//! text_any     = ["CVE-", "firmware"]
//!
//! [rule.crawl]
//! engine    = "auto"
//! depth     = 3
//! max_pages = 2000
//! rate      = "1/s"
//! schedule  = "0 3 * * *"
//!
//! [rule.compare]
//! ignore   = [".cookie-banner", "time", "#related"]
//! alert_at = "5%"
//!
//! [rule.retain]
//! keep  = "changed-only"
//! quota = "10GB"
//!
//! [rule.replay]
//! ignore_params    = ["sid"]
//! ignore_json_keys = ["ts", "requestId"]
//! freeze_clock     = false
//!
//! [[alert]]
//! name  = "advisories by mail"
//! rules = ["Vendor advisories"]        # default: every rule
//! [alert.email]
//! smtp         = "smtp.example.com:587"
//! user         = "ferovault"
//! password_env = "FEROVAULT_SMTP_PASSWORD"
//! from         = "ferovault@example.com"
//! to           = ["me@example.com"]
//! ```

use serde::{Deserialize, Serialize};

use crate::units::{Percent, Rate, Schedule, Size, Span};

/// A whole rule file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesFile {
    /// Quota for the whole server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<Size>,
    /// URL patterns never archived, whatever the rules say.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub never_archive: Vec<String>,
    /// Collections with their own quota or retention.
    #[serde(default, rename = "collection", skip_serializing_if = "Vec::is_empty")]
    pub collections: Vec<Collection>,
    /// The rules, highest first.
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleSpec>,
    /// Where change alerts go.
    #[serde(default, rename = "alert", skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<AlertSpec>,
    /// The console's address, for the link in an alert
    /// (`<console_url>/changes/<id>`). Without it alerts have no link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_url: Option<String>,
}

/// One place alerts go: a name, the rules it listens to, and exactly one
/// of the sink tables.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertSpec {
    /// Unique among the alerts; delivery is tracked under this name.
    pub name: String,
    /// Rules whose changes go here (empty: every rule).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// A notice in the console, and a line in the server log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<ConsoleSink>,
    /// A mail over SMTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<EmailSink>,
    /// A JSON POST.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook: Option<WebhookSink>,
    /// A syslog message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog: Option<SyslogSink>,
    /// An item in an RSS file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss: Option<RssSink>,
}

/// `[alert.console]`: no settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleSink {}

/// How the mail connection is encrypted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    /// Plain connection upgraded with STARTTLS, which must succeed (port 587).
    #[default]
    Starttls,
    /// TLS from the start (port 465).
    Tls,
    /// No encryption. Only without `user`: a password is never sent in the
    /// clear.
    None,
}

/// `[alert.email]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailSink {
    /// `host` or `host:port` (port default: 587, 465 with `tls = "tls"`,
    /// 25 with `tls = "none"`).
    pub smtp: String,
    /// Encryption (default `"starttls"`).
    #[serde(default, skip_serializing_if = "is_default")]
    pub tls: SmtpTls,
    /// Login name, if the server needs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The environment variable that holds the password. The password is
    /// not written in the rule file, which the console and extension edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_env: Option<String>,
    /// A private CA's certificate (PEM file) that the server's
    /// certificate may also chain to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<std::path::PathBuf>,
    /// Sender: `a@b.example` or `Name <a@b.example>`.
    pub from: String,
    /// Recipients.
    pub to: Vec<String>,
}

/// `[alert.webhook]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookSink {
    /// `https://` or `http://` address that gets the POST.
    pub url: String,
    /// The environment variable with a shared secret. With it, the body's
    /// HMAC-SHA256 goes in `X-FeroVault-Signature: sha256=<hex>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<String>,
    /// A private CA's certificate (PEM file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<std::path::PathBuf>,
}

/// `[alert.syslog]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogSink {
    /// `udp://host:port`, `tcp://host:port` (RFC 5424, octet counting on
    /// TCP) or `unix:/path` (the local form, as `syslog(3)` sends it).
    /// Default `unix:/dev/log`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Facility name (default `"daemon"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facility: Option<String>,
}

/// `[alert.rss]`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RssSink {
    /// The feed file, rewritten on each alert. Serve it with any web
    /// server, or open it in a feed reader.
    pub file: std::path::PathBuf,
    /// How many alerts the feed keeps (default 50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<u32>,
    /// The feed's title (default `"FeroVault changes"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Syslog facility names, in code order (kern = 0).
pub const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

fn is_default<T: Default + PartialEq>(t: &T) -> bool {
    *t == T::default()
}

/// A collection's own limits.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Collection {
    /// The name rules refer to.
    pub name: String,
    /// Quota for the collection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<Size>,
    /// Retention for the collection's captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain: Option<Retain>,
}

/// One rule.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    /// Unique name, shown in dry runs and on captures.
    pub name: String,
    /// The collection its captures go to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    /// A disabled rule is ignored.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// URL patterns the rule covers.
    pub include: Vec<String>,
    /// URL patterns it never archives. One of these matching ends the
    /// search: lower rules are not asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Which responses to keep.
    #[serde(default)]
    pub criteria: Criteria,
    /// How to crawl (used by the crawler, step 2b).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crawl: Option<Crawl>,
    /// How to compare captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compare: Option<Compare>,
    /// How long to keep captures (enforced by step 2h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain: Option<Retain>,
    /// Replay settings for the URLs this rule archives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<Replay>,
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// Which responses a rule keeps. An empty list means any.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Criteria {
    /// Media types such as `text/html` or `image/*`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_type: Vec<String>,
    /// Files above this size are kept without their body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size: Option<Size>,
    /// Responses smaller than this are not kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_size: Option<Size>,
    /// HTTP status codes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status: Vec<u16>,
    /// Page languages, such as `en` (also matches `en-GB`). Pages only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub language: Vec<String>,
    /// Keep a page only if its text contains one of these (case does not
    /// matter). Pages only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_any: Vec<String>,
    /// Keep a page only if this CSS selector matches. Pages only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Largest link depth from the crawl start (crawled pages only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    /// Keep only responses whose `Last-Modified` is on or after this date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_after: Option<toml::value::Datetime>,
}

/// Crawl settings.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crawl {
    /// Which engine fetches pages.
    #[serde(default)]
    pub engine: Engine,
    /// Start URLs. Without them the crawl starts at the include patterns
    /// that are plain URLs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub start: Vec<String>,
    /// Link depth from the start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<u32>,
    /// Most pages per run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pages: Option<u64>,
    /// Requests per host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<Rate>,
    /// When to run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    /// Shortest time between runs of an adaptive schedule (default 1h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_min: Option<Span>,
    /// Longest time between runs of an adaptive schedule (default 7d).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_max: Option<Span>,
    /// Obey robots.txt (default true).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub robots: bool,
    /// Allow hosts on private, loopback and link-local addresses (default
    /// false).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_network: bool,
    /// A cookie (`name=value`) sent to the site's pages, so that its consent
    /// dialog is not shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_cookie: Option<String>,
    /// A CSS selector clicked after a page loads in Chromium to dismiss the
    /// consent dialog; the page is then loaded again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_click: Option<String>,
    /// Store a screenshot of each page with its capture in the archive
    /// (needs `engine = "chromium"`; default false). Up to a few MB per
    /// page and run.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub screenshots: bool,
}

impl Default for Crawl {
    fn default() -> Self {
        Self {
            engine: Engine::default(),
            start: Vec::new(),
            depth: None,
            max_pages: None,
            rate: None,
            schedule: None,
            interval_min: None,
            interval_max: None,
            robots: true,
            private_network: false,
            consent_cookie: None,
            consent_click: None,
            screenshots: false,
        }
    }
}

/// Link depth when a crawl sets none.
pub const DEFAULT_DEPTH: u32 = 2;

/// Shortest interval of an adaptive schedule when none is set.
pub const DEFAULT_INTERVAL_MIN: std::time::Duration = std::time::Duration::from_secs(3600);

/// Longest interval of an adaptive schedule when none is set.
pub const DEFAULT_INTERVAL_MAX: std::time::Duration = std::time::Duration::from_secs(7 * 86_400);

/// Pages per run when a crawl sets none.
pub const DEFAULT_MAX_PAGES: u64 = 1000;

/// Crawl engine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// HTTP first, Chromium for pages that need scripts.
    #[default]
    Auto,
    /// HTTP only.
    Http,
    /// Chromium only.
    Chromium,
}

/// Comparison settings.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compare {
    /// CSS selectors of regions to ignore.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<String>,
    /// Alert when at least this much changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_at: Option<Percent>,
    /// Ask the server first whether a page changed (ETag or Last-Modified),
    /// so that an unchanged page is not downloaded (default true).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub conditional: bool,
    /// Compare links, headings, forms, scripts and headers of changed
    /// pages in every run (step 4; default false).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structure: bool,
    /// Take a screenshot of each page in every run and compare it with the
    /// last one (step 5; needs `engine = "chromium"`; default false).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub visual: bool,
}

/// Retention settings.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retain {
    /// What to keep.
    #[serde(default)]
    pub keep: Keep,
    /// With `keep = "last"`: how many captures per page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<u32>,
    /// With `keep = "thinning"`: the steps, youngest first. Without them,
    /// every capture for 7 days, one a day for 30 days, then one a month.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thinning: Vec<ThinStep>,
    /// Quota for this rule's captures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<Size>,
}

/// What retention keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Keep {
    /// Every capture.
    #[default]
    All,
    /// Only captures that differ from the one before.
    ChangedOnly,
    /// The last N captures of each page (`last = N`).
    Last,
    /// Fewer captures as they get older (`thinning = [...]`).
    Thinning,
}

/// One thinning step: captures younger than `within` keep one per
/// `one_per` (or all, without `one_per`). The last step has no `within`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThinStep {
    /// Applies to captures younger than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<Span>,
    /// Keep one capture per this much time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub one_per: Option<Span>,
}

impl ThinStep {
    /// The default: all for 7 days, one a day for 30 days, then one a month.
    pub fn defaults() -> Vec<ThinStep> {
        let d = |n: u64| Span(std::time::Duration::from_secs(n * 86_400));
        vec![
            ThinStep {
                within: Some(d(7)),
                one_per: None,
            },
            ThinStep {
                within: Some(d(30)),
                one_per: Some(d(1)),
            },
            ThinStep {
                within: None,
                one_per: Some(d(30)),
            },
        ]
    }
}

/// Replay settings (DESIGN.md, per-site rules).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replay {
    /// Query parameters ignored when matching, such as a session id.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_params: Vec<String>,
    /// JSON keys ignored in request bodies, at any depth.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_json_keys: Vec<String>,
    /// Match requests without their body.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_body: bool,
    /// Freeze the clock in replayed pages (None: the proxy default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_clock: Option<bool>,
}
