// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Alert sinks (DESIGN "Alerts"): a change at or above a rule's `alert_at`
//! goes to the console, email, a webhook, syslog or an RSS feed, with the
//! text difference and a link to the comparison.
//!
//! This module only sends. Which changes go where, and what was sent
//! already, is the crawler's job (its change table is the source).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use ferovault_rules::{AlertSpec, EmailSink, FACILITIES, SmtpTls, SyslogSink, WebhookSink};
use http_body_util::{BodyExt, Full};
use serde_json::json;

/// Longest a sink may take to send one alert.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest syslog message: RFC 5426 receivers must take 480 bytes and
/// should take 2048.
const SYSLOG_MAX: usize = 2048;

/// One change to report.
#[derive(Clone, Debug, PartialEq)]
pub struct Alert {
    /// The change's id (the crawler's change table).
    pub id: i64,
    /// The rule that found it.
    pub rule: String,
    /// The page.
    pub url: String,
    /// When (ms since the epoch).
    pub at_ms: i64,
    /// Share of words changed (0 to 1).
    pub ratio: f64,
    /// The text difference, as the comparison shows it.
    pub diff: String,
    /// Structure added and removed (step 4), if compared.
    pub structure: Option<String>,
    /// Changed screenshot areas (step 5), if compared.
    pub visual: Option<String>,
    /// The comparison in the console, when `console_url` is set.
    pub link: Option<String>,
}

impl Alert {
    /// The link for change `id`, under the console's address.
    pub fn link_for(console_url: Option<&str>, id: i64) -> Option<String> {
        console_url.map(|u| format!("{}/changes/{id}", u.trim_end_matches('/')))
    }

    /// One line: `<url> changed 25.0% (rule "news")`.
    pub fn title(&self) -> String {
        format!(
            "{} changed {:.1}% (rule {:?})",
            self.url,
            self.ratio * 100.0,
            self.rule
        )
    }

    /// When, as RFC 3339 in UTC.
    pub fn time(&self) -> String {
        jiff::Timestamp::from_millisecond(self.at_ms)
            .map(|t| t.to_string())
            .unwrap_or_default()
    }

    /// The full text: title, time, link and the differences.
    pub fn text(&self) -> String {
        let mut s = format!("{}\nFound at {}.\n", self.title(), self.time());
        if let Some(l) = &self.link {
            s.push_str(&format!("Comparison: {l}\n"));
        }
        s.push_str("\nText difference:\n");
        s.push_str(&self.diff);
        for (name, part) in [("Structure", &self.structure), ("Screenshot", &self.visual)] {
            if let Some(p) = part {
                s.push_str(&format!("\n{name}:\n{p}"));
            }
        }
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s
    }

    /// The webhook body.
    pub fn json(&self) -> serde_json::Value {
        json!({
            "id": self.id,
            "rule": self.rule,
            "url": self.url,
            "at": self.time(),
            "ratio": self.ratio,
            "title": self.title(),
            "diff": self.diff,
            "structure": self.structure,
            "visual": self.visual,
            "link": self.link,
        })
    }
}

/// Why an alert was not sent.
#[derive(Debug, thiserror::Error)]
pub enum AlertError {
    /// The settings cannot be used (a variable is missing, a file unreadable).
    #[error("settings: {0}")]
    Config(String),
    /// Reading or writing a file or socket.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The mail server.
    #[error("mail: {0}")]
    Mail(String),
    /// The webhook.
    #[error("webhook: {0}")]
    Http(String),
    /// It took longer than [`SEND_TIMEOUT`].
    #[error("no answer within {}s", SEND_TIMEOUT.as_secs())]
    Timeout,
}

/// A sink ready to send.
pub enum Sink {
    /// A line in the server log; the console shows the stored alert.
    Console,
    /// Mail.
    Email(Box<Email>),
    /// JSON POST.
    Webhook(Box<Webhook>),
    /// Syslog.
    Syslog(Syslog),
    /// RSS file.
    Rss(Rss),
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Sink::Console => "console",
            Sink::Email(_) => "email",
            Sink::Webhook(_) => "webhook",
            Sink::Syslog(_) => "syslog",
            Sink::Rss(_) => "rss",
        })
    }
}

impl Sink {
    /// Build a sink from its settings (checked when the rules were
    /// loaded). Secrets are read from the environment here.
    pub fn new(spec: &AlertSpec, console_url: Option<&str>) -> Result<Sink, AlertError> {
        Self::with_env(spec, console_url, &|v| std::env::var(v).ok())
    }

    /// [`Sink::new`], with secrets looked up by `env` instead of the
    /// process environment.
    pub fn with_env(
        spec: &AlertSpec,
        console_url: Option<&str>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Sink, AlertError> {
        if spec.console.is_some() {
            Ok(Sink::Console)
        } else if let Some(e) = &spec.email {
            Ok(Sink::Email(Box::new(Email::new(e, env)?)))
        } else if let Some(w) = &spec.webhook {
            Ok(Sink::Webhook(Box::new(Webhook::new(w, env)?)))
        } else if let Some(s) = &spec.syslog {
            Ok(Sink::Syslog(Syslog::new(s)?))
        } else if let Some(r) = &spec.rss {
            Ok(Sink::Rss(Rss {
                file: r.file.clone(),
                items: r.items.unwrap_or(50) as usize,
                title: r
                    .title
                    .clone()
                    .unwrap_or_else(|| "FeroVault changes".into()),
                link: console_url.map(str::to_owned),
            }))
        } else {
            Err(AlertError::Config(format!(
                "alert {:?} has no sink",
                spec.name
            )))
        }
    }

    /// Whether this is a feed: it shows the latest alerts as a whole
    /// ([`Sink::write_feed`]) instead of sending each one.
    pub fn is_feed(&self) -> bool {
        matches!(self, Sink::Rss(_))
    }

    /// How many alerts a feed holds.
    pub fn feed_items(&self) -> usize {
        match self {
            Sink::Rss(r) => r.items,
            _ => 0,
        }
    }

    /// Send one alert.
    pub async fn send(&self, a: &Alert) -> Result<(), AlertError> {
        let work = async {
            match self {
                Sink::Console => {
                    tracing::warn!(
                        target: "ferovault::alert",
                        rule = %a.rule,
                        url = %a.url,
                        ratio = a.ratio,
                        link = a.link.as_deref().unwrap_or(""),
                        "page changed"
                    );
                    Ok(())
                }
                Sink::Email(e) => e.send(a).await,
                Sink::Webhook(w) => w.send(a).await,
                Sink::Syslog(s) => s.send(a).await,
                Sink::Rss(_) => Err(AlertError::Config(
                    "a feed is written with write_feed".into(),
                )),
            }
        };
        tokio::time::timeout(SEND_TIMEOUT, work)
            .await
            .map_err(|_| AlertError::Timeout)?
    }

    /// Write a feed with these alerts, newest first. Only for feeds.
    pub fn write_feed(&self, items: &[Alert]) -> Result<(), AlertError> {
        match self {
            Sink::Rss(r) => r.write(items),
            other => Err(AlertError::Config(format!("{other:?} is not a feed"))),
        }
    }
}

/// Split `host`, `host:port`, `[v6]` or `[v6]:port`.
fn host_port(s: &str, default: u16) -> Result<(String, u16), AlertError> {
    let bad = || AlertError::Config(format!("{s:?} is not host or host:port"));
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']').ok_or_else(bad)?;
        (h, after.strip_prefix(':'))
    } else {
        match s.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (s, None),
        }
    };
    let port = match port {
        Some(p) => p.parse().map_err(|_| bad())?,
        None => default,
    };
    Ok((host.to_owned(), port))
}

fn env_secret(env: &dyn Fn(&str) -> Option<String>, name: &str) -> Result<String, AlertError> {
    env(name).ok_or_else(|| AlertError::Config(format!("environment variable {name} is not set")))
}

fn read_pem(path: &Path) -> Result<Vec<u8>, AlertError> {
    std::fs::read(path).map_err(|e| AlertError::Config(format!("{}: {e}", path.display())))
}

/// The address part of `Name <address>`, or the whole string.
fn bare_address(s: &str) -> &str {
    match (s.rfind('<'), s.ends_with('>')) {
        (Some(i), true) => &s[i + 1..s.len() - 1],
        _ => s.trim(),
    }
}

/// A header value as RFC 2047 encoded words (UTF-8, base64), folded so
/// that no line is long.
fn encoded_words(s: &str) -> String {
    let mut words = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if cur.len() + ch.len_utf8() > 45 {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(ch);
    }
    if !cur.is_empty() || words.is_empty() {
        words.push(cur);
    }
    words
        .iter()
        .map(|w| format!("=?utf-8?b?{}?=", B64.encode(w)))
        .collect::<Vec<_>>()
        .join("\r\n ")
}

/// A mailbox for a header: plain when it is ASCII, else the name encoded.
fn mailbox_header(s: &str) -> String {
    if s.is_ascii() {
        return s.to_owned();
    }
    match s.rfind('<') {
        Some(i) => format!("{} {}", encoded_words(s[..i].trim()), &s[i..]),
        None => s.to_owned(),
    }
}

/// Mail over SMTP.
pub struct Email {
    transport: lettre::AsyncSmtpTransport<lettre::Tokio1Executor>,
    envelope: lettre::address::Envelope,
    from: String,
    to: Vec<String>,
}

impl Email {
    fn new(e: &EmailSink, env: &dyn Fn(&str) -> Option<String>) -> Result<Self, AlertError> {
        use lettre::transport::smtp::authentication::Credentials;
        use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
        let default_port = match e.tls {
            SmtpTls::Starttls => 587,
            SmtpTls::Tls => 465,
            SmtpTls::None => 25,
        };
        let (host, port) = host_port(&e.smtp, default_port)?;
        let tls = if e.tls == SmtpTls::None {
            Tls::None
        } else {
            let mut b = TlsParameters::builder(host.clone());
            if let Some(ca) = &e.ca {
                let c = Certificate::from_pem(&read_pem(ca)?)
                    .map_err(|x| AlertError::Config(format!("{}: {x}", ca.display())))?;
                b = b.add_root_certificate(c);
            }
            let p = b
                .build_rustls()
                .map_err(|x| AlertError::Config(x.to_string()))?;
            if e.tls == SmtpTls::Tls {
                Tls::Wrapper(p)
            } else {
                Tls::Required(p)
            }
        };
        let mut t = lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::builder_dangerous(host)
            .port(port)
            .tls(tls)
            .timeout(Some(SEND_TIMEOUT));
        if let (Some(user), Some(var)) = (&e.user, &e.password_env) {
            t = t.credentials(Credentials::new(user.clone(), env_secret(env, var)?));
        }
        let addr = |s: &str| {
            bare_address(s)
                .parse::<lettre::Address>()
                .map_err(|x| AlertError::Config(format!("{s:?}: {x}")))
        };
        let envelope = lettre::address::Envelope::new(
            Some(addr(&e.from)?),
            e.to.iter().map(|t| addr(t)).collect::<Result<_, _>>()?,
        )
        .map_err(|x| AlertError::Config(x.to_string()))?;
        Ok(Self {
            transport: t.build(),
            envelope,
            from: e.from.clone(),
            to: e.to.clone(),
        })
    }

    /// The message as sent (RFC 5322, body in base64).
    pub fn message(&self, a: &Alert, date: SystemTime) -> Vec<u8> {
        let domain = bare_address(&self.from)
            .rsplit_once('@')
            .map_or("ferovault.invalid", |(_, d)| d);
        let mut m = String::new();
        m.push_str(&format!("Date: {}\r\n", httpdate::fmt_http_date(date)));
        m.push_str(&format!("From: {}\r\n", mailbox_header(&self.from)));
        let to: Vec<String> = self.to.iter().map(|t| mailbox_header(t)).collect();
        m.push_str(&format!("To: {}\r\n", to.join(",\r\n ")));
        m.push_str(&format!(
            "Subject: {}\r\n",
            encoded_words(&format!("FeroVault: {}", a.title()))
        ));
        m.push_str(&format!(
            "Message-ID: <change-{}-{}@{domain}>\r\n",
            a.id, a.at_ms
        ));
        m.push_str(&format!("X-FeroVault-Change: {}\r\n", a.id));
        m.push_str("MIME-Version: 1.0\r\n");
        m.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        m.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        let body = B64.encode(a.text().replace('\n', "\r\n"));
        for line in body.as_bytes().chunks(76) {
            m.push_str(std::str::from_utf8(line).unwrap_or_default());
            m.push_str("\r\n");
        }
        m.into_bytes()
    }

    async fn send(&self, a: &Alert) -> Result<(), AlertError> {
        use lettre::AsyncTransport;
        let msg = self.message(a, SystemTime::now());
        self.transport
            .send_raw(&self.envelope, &msg)
            .await
            .map(|_| ())
            .map_err(|e| AlertError::Mail(e.to_string()))
    }
}

/// An error with its causes: `a: b: c`.
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        let m = c.to_string();
        if !s.contains(&m) {
            s.push_str(": ");
            s.push_str(&m);
        }
        src = c.source();
    }
    s
}

type HttpsClient = hyper_util::client::legacy::Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<Bytes>,
>;

/// A JSON POST.
pub struct Webhook {
    url: String,
    secret: Option<String>,
    client: HttpsClient,
}

/// The signature header's value for a body: `sha256=<hex>` of its
/// HMAC-SHA256 under the shared secret.
pub fn signature(secret: &str, body: &[u8]) -> String {
    use hmac::{KeyInit, Mac};
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes())
        .expect("HMAC takes a key of any length");
    m.update(body);
    let hex: String = m
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256={hex}")
}

impl Webhook {
    fn new(w: &WebhookSink, env: &dyn Fn(&str) -> Option<String>) -> Result<Self, AlertError> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(c);
        }
        if let Some(ca) = &w.ca {
            let pem = read_pem(ca)?;
            for c in CertificateDer::pem_slice_iter(&pem) {
                let c = c.map_err(|e| AlertError::Config(format!("{}: {e}", ca.display())))?;
                roots
                    .add(c)
                    .map_err(|e| AlertError::Config(format!("{}: {e}", ca.display())))?;
            }
        }
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| AlertError::Config(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(cfg)
            .https_or_http()
            .enable_http1()
            .build();
        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build(https);
        Ok(Self {
            url: w.url.clone(),
            secret: w
                .secret_env
                .as_deref()
                .map(|v| env_secret(env, v))
                .transpose()?,
            client,
        })
    }

    async fn send(&self, a: &Alert) -> Result<(), AlertError> {
        let body = serde_json::to_vec(&a.json()).unwrap_or_default();
        let mut req = hyper::Request::post(&self.url)
            .header("content-type", "application/json")
            .header(
                "user-agent",
                concat!("FeroVault/", env!("CARGO_PKG_VERSION")),
            )
            .header("x-ferovault-change", a.id.to_string());
        if let Some(s) = &self.secret {
            req = req.header("x-ferovault-signature", signature(s, &body));
        }
        let req = req
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| AlertError::Http(e.to_string()))?;
        let resp = self
            .client
            .request(req)
            .await
            .map_err(|e| AlertError::Http(chain(&e)))?;
        let status = resp.status();
        // Read the answer to the end so the connection can be reused.
        let _ = resp.into_body().collect().await;
        if status.is_success() {
            Ok(())
        } else {
            Err(AlertError::Http(format!("answered {status}")))
        }
    }
}

enum Transport {
    Udp(String),
    Tcp(String),
    Unix(PathBuf),
}

/// Syslog: RFC 5424 over UDP or TCP (octet counting, RFC 6587), or the
/// local form that `syslog(3)` sends to a Unix socket.
pub struct Syslog {
    transport: Transport,
    facility: u8,
}

/// Severity "notice": normal but significant.
const NOTICE: u8 = 5;

impl Syslog {
    fn new(s: &SyslogSink) -> Result<Self, AlertError> {
        let addr = s.address.as_deref().unwrap_or("unix:/dev/log");
        let transport = if let Some(a) = addr.strip_prefix("udp://") {
            Transport::Udp(a.to_owned())
        } else if let Some(a) = addr.strip_prefix("tcp://") {
            Transport::Tcp(a.to_owned())
        } else if let Some(p) = addr.strip_prefix("unix:") {
            Transport::Unix(PathBuf::from(p))
        } else {
            return Err(AlertError::Config(format!(
                "{addr:?} is not a syslog address"
            )));
        };
        let f = s.facility.as_deref().unwrap_or("daemon");
        let facility = FACILITIES
            .iter()
            .position(|x| *x == f)
            .ok_or_else(|| AlertError::Config(format!("{f:?} is not a syslog facility")))?;
        Ok(Self {
            transport,
            facility: facility as u8,
        })
    }

    /// The message text: the title, the link and the first lines of the
    /// difference, on one line.
    fn summary(a: &Alert) -> String {
        let mut s = a.title();
        if let Some(l) = &a.link {
            s.push_str(&format!(" {l}"));
        }
        let diff: Vec<&str> = a.diff.lines().filter(|l| !l.is_empty()).collect();
        if !diff.is_empty() {
            s.push_str(": ");
            s.push_str(&diff.join(" | "));
        }
        s.chars().filter(|c| !c.is_control()).collect()
    }

    /// The RFC 5424 form, at most 2048 bytes.
    pub fn rfc5424(&self, a: &Alert) -> Vec<u8> {
        let head = format!(
            "<{}>1 {} - ferovault {} change - \u{FEFF}",
            self.facility * 8 + NOTICE,
            a.time(),
            std::process::id()
        );
        truncated(head + &Self::summary(a))
    }

    /// The local form: `<pri>Mmm dd hh:mm:ss ferovault[pid]: text`.
    pub fn local(&self, a: &Alert) -> Vec<u8> {
        let t = jiff::Timestamp::from_millisecond(a.at_ms)
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .strftime("%b %e %H:%M:%S");
        truncated(format!(
            "<{}>{t} ferovault[{}]: {}",
            self.facility * 8 + NOTICE,
            std::process::id(),
            Self::summary(a)
        ))
    }

    async fn send(&self, a: &Alert) -> Result<(), AlertError> {
        use tokio::io::AsyncWriteExt;
        match &self.transport {
            Transport::Udp(addr) => {
                let to = tokio::net::lookup_host(addr)
                    .await?
                    .next()
                    .ok_or_else(|| AlertError::Config(format!("{addr:?} does not resolve")))?;
                let bind = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let sock = tokio::net::UdpSocket::bind(bind).await?;
                sock.send_to(&self.rfc5424(a), to).await?;
            }
            Transport::Tcp(addr) => {
                let mut s = tokio::net::TcpStream::connect(addr).await?;
                let m = self.rfc5424(a);
                let mut frame = format!("{} ", m.len()).into_bytes();
                frame.extend_from_slice(&m);
                s.write_all(&frame).await?;
                s.shutdown().await?;
            }
            Transport::Unix(path) => send_unix(path, &self.local(a)).await?,
        }
        Ok(())
    }
}

#[cfg(unix)]
async fn send_unix(path: &Path, m: &[u8]) -> std::io::Result<()> {
    let s = tokio::net::UnixDatagram::unbound()?;
    s.send_to(m, path).await.map(|_| ())
}

#[cfg(not(unix))]
async fn send_unix(_: &Path, _: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "unix: syslog addresses need a Unix system; use udp:// or tcp://",
    ))
}

/// Cut to [`SYSLOG_MAX`] bytes at a character boundary.
fn truncated(mut s: String) -> Vec<u8> {
    if s.len() > SYSLOG_MAX {
        let mut end = SYSLOG_MAX;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s.into_bytes()
}

/// An RSS 2.0 file with the latest alerts.
pub struct Rss {
    file: PathBuf,
    items: usize,
    title: String,
    link: Option<String>,
}

fn xml(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            // XML 1.0 has no other control characters.
            c if c.is_control() && !matches!(c, '\n' | '\t' | '\r') => {}
            c => o.push(c),
        }
    }
    o
}

fn rfc822(ms: i64) -> String {
    let t = UNIX_EPOCH + Duration::from_millis(ms.max(0) as u64);
    httpdate::fmt_http_date(t)
}

impl Rss {
    /// The feed text for these alerts (newest first; cut to `items`).
    pub fn feed(&self, items: &[Alert]) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let link = self.link.clone().unwrap_or_else(|| {
            url::Url::from_file_path(std::path::absolute(&self.file).unwrap_or_default())
                .map_or_else(|_| "about:blank".into(), |u| u.to_string())
        });
        let mut s = String::from(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<rss version=\"2.0\">\n<channel>\n",
        );
        s.push_str(&format!("<title>{}</title>\n", xml(&self.title)));
        s.push_str(&format!("<link>{}</link>\n", xml(&link)));
        s.push_str("<description>Changes found by FeroVault</description>\n");
        s.push_str(&format!("<lastBuildDate>{}</lastBuildDate>\n", rfc822(now)));
        for a in items.iter().take(self.items) {
            s.push_str("<item>\n");
            s.push_str(&format!("<title>{}</title>\n", xml(&a.title())));
            if let Some(l) = &a.link {
                s.push_str(&format!("<link>{}</link>\n", xml(l)));
            }
            s.push_str(&format!(
                "<guid isPermaLink=\"false\">ferovault-change-{}</guid>\n",
                a.id
            ));
            s.push_str(&format!("<pubDate>{}</pubDate>\n", rfc822(a.at_ms)));
            // The description is HTML, written as escaped text.
            let html = format!("<pre>{}</pre>", xml(&a.text()));
            s.push_str(&format!("<description>{}</description>\n", xml(&html)));
            s.push_str("</item>\n");
        }
        s.push_str("</channel>\n</rss>\n");
        s
    }

    /// Replace the file, so a reader never sees half a feed.
    fn write(&self, items: &[Alert]) -> Result<(), AlertError> {
        use std::io::Write;
        let dir = self
            .file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = self
            .file
            .file_name()
            .ok_or_else(|| AlertError::Config(format!("{} is not a file", self.file.display())))?;
        let tmp = dir.join(format!(
            ".{}.{}.tmp",
            name.to_string_lossy(),
            std::process::id()
        ));
        let r = (|| {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(self.feed(items).as_bytes())?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &self.file)
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        Ok(r?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_port() {
        assert_eq!(
            host_port("a.example", 587).unwrap(),
            ("a.example".into(), 587)
        );
        assert_eq!(
            host_port("a.example:25", 587).unwrap(),
            ("a.example".into(), 25)
        );
        assert_eq!(host_port("[::1]:2525", 587).unwrap(), ("::1".into(), 2525));
        assert_eq!(host_port("[::1]", 587).unwrap(), ("::1".into(), 587));
        assert!(host_port("a:b", 1).is_err());
    }

    #[test]
    fn encoded_words_round_trip_and_stay_short() {
        let s = "FeroVault: https://ü.example/ changed 12.5% (rule \"nieuws\") ".repeat(3);
        let e = encoded_words(&s);
        let mut back = String::new();
        for line in e.split("\r\n ") {
            assert!(line.len() <= 76, "{line}");
            let b = line
                .strip_prefix("=?utf-8?b?")
                .unwrap()
                .strip_suffix("?=")
                .unwrap();
            back.push_str(&String::from_utf8(B64.decode(b).unwrap()).unwrap());
        }
        assert_eq!(back, s);
    }

    #[test]
    fn syslog_is_cut_at_a_character() {
        let s = "é".repeat(SYSLOG_MAX);
        let t = truncated(s);
        assert!(t.len() <= SYSLOG_MAX);
        assert!(String::from_utf8(t).is_ok());
    }
}
