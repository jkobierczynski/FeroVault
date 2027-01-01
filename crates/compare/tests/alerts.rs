// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Each alert sink against a local stand-in for where it sends.

mod sinks;

use std::time::Duration;

use ferovault_compare::alert::{Alert, AlertError, Sink};
use ferovault_rules::{
    AlertSpec, ConsoleSink, EmailSink, RssSink, SmtpTls, SyslogSink, WebhookSink,
};

fn alert(id: i64) -> Alert {
    Alert {
        id,
        rule: "news".into(),
        url: "https://news.example/a?x=<1>&y".into(),
        // 2026-01-02T03:04:05Z, plus one minute per id.
        at_ms: 1_767_323_045_000 + id * 60_000,
        ratio: 0.25,
        diff: "changed 25.0% (4 of 16 words), significant\n@ #stock\n- Sold out\n+ In stock\n"
            .into(),
        structure: Some("+ link https://news.example/b\n".into()),
        visual: None,
        link: Alert::link_for(Some("https://fv.lan:8443/"), id),
    }
}

fn spec(name: &str) -> AlertSpec {
    AlertSpec {
        name: name.into(),
        ..AlertSpec::default()
    }
}

fn env(v: &str) -> Option<String> {
    match v {
        "FV_PW" => Some("s3cret".into()),
        "FV_HOOK" => Some("hook-key".into()),
        _ => None,
    }
}

#[test]
fn the_alert_text_has_the_difference_and_the_link() {
    let a = alert(7);
    assert_eq!(a.link.as_deref(), Some("https://fv.lan:8443/changes/7"));
    assert_eq!(
        a.title(),
        "https://news.example/a?x=<1>&y changed 25.0% (rule \"news\")"
    );
    assert_eq!(
        a.text(),
        "https://news.example/a?x=<1>&y changed 25.0% (rule \"news\")\n\
         Found at 2026-01-02T03:11:05Z.\n\
         Comparison: https://fv.lan:8443/changes/7\n\
         \n\
         Text difference:\n\
         changed 25.0% (4 of 16 words), significant\n\
         @ #stock\n\
         - Sold out\n\
         + In stock\n\
         \n\
         Structure:\n\
         + link https://news.example/b\n"
    );
    // Without console_url there is no link, and no empty line for it.
    assert_eq!(Alert::link_for(None, 7), None);
}

#[tokio::test]
async fn console() {
    let mut s = spec("log");
    s.console = Some(ConsoleSink {});
    let sink = Sink::new(&s, None).unwrap();
    sink.send(&alert(1)).await.unwrap();
    assert!(!sink.is_feed());
}

fn email(addr: std::net::SocketAddr, tls: SmtpTls) -> EmailSink {
    EmailSink {
        smtp: addr.to_string(),
        tls,
        from: "FeroVault <fv@example.com>".into(),
        to: vec!["me@example.com".into(), "Jürgen <j@example.nl>".into()],
        ..EmailSink::default()
    }
}

#[tokio::test]
async fn email_plain() {
    let srv = sinks::smtp(None).await;
    let mut s = spec("mail");
    s.email = Some(email(srv.addr, SmtpTls::None));
    Sink::with_env(&s, None, &env)
        .unwrap()
        .send(&alert(3))
        .await
        .unwrap();
    let got = srv.got.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    let m = &got[0];
    assert!(!m.tls && m.auth.is_none());
    assert_eq!(m.from, "<fv@example.com>");
    assert_eq!(m.to, ["<me@example.com>", "<j@example.nl>"]);
    let h = |n| sinks::mail_header(&m.data, n).unwrap();
    assert_eq!(h("From"), "FeroVault <fv@example.com>");
    assert_eq!(
        h("To"),
        "me@example.com, =?utf-8?b?SsO8cmdlbg==?= <j@example.nl>"
    );
    assert_eq!(h("Content-Type"), "text/plain; charset=utf-8");
    assert_eq!(
        h("Message-ID"),
        format!("<change-3-{}@example.com>", alert(3).at_ms)
    );
    assert_eq!(h("X-FeroVault-Change"), "3");
    let subject: String = h("Subject")
        .split(' ')
        .map(|w| {
            use base64::Engine as _;
            let b = w
                .strip_prefix("=?utf-8?b?")
                .unwrap()
                .strip_suffix("?=")
                .unwrap();
            String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b).unwrap()).unwrap()
        })
        .collect();
    assert_eq!(subject, format!("FeroVault: {}", alert(3).title()));
    assert_eq!(
        sinks::mail_body(&m.data),
        alert(3).text().replace('\n', "\r\n")
    );
}

#[tokio::test]
async fn email_starttls_with_login_and_its_controls() {
    let dir = tempfile::tempdir().unwrap();
    let t = sinks::tls();
    let ca = sinks::ca_file(&t, dir.path());
    let srv = sinks::smtp(Some(t.acceptor.clone())).await;
    let mut e = email(srv.addr, SmtpTls::Starttls);
    e.smtp = format!("localhost:{}", srv.addr.port());
    e.user = Some("fv".into());
    e.password_env = Some("FV_PW".into());
    e.ca = Some(ca);
    let mut s = spec("mail");
    s.email = Some(e.clone());
    Sink::with_env(&s, None, &env)
        .unwrap()
        .send(&alert(4))
        .await
        .unwrap();
    {
        let got = srv.got.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert!(got[0].tls, "the mail went after STARTTLS");
        assert_eq!(got[0].auth, Some(("fv".into(), "s3cret".into())));
        assert!(!got[0].data.is_empty());
    }

    // Control 1: without the private CA the certificate is not trusted;
    // nothing is sent, no password either.
    e.ca = None;
    s.email = Some(e.clone());
    let err = Sink::with_env(&s, None, &env)
        .unwrap()
        .send(&alert(5))
        .await
        .unwrap_err();
    assert!(matches!(err, AlertError::Mail(_)), "{err}");
    assert!(
        err.to_string()
            .contains("invalid peer certificate: UnknownIssuer"),
        "{err}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let got = srv.got.lock().unwrap();
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(!got[1].tls && got[1].auth.is_none() && got[1].data.is_empty());
    }

    // Control 2: a server that does not offer STARTTLS. "starttls" means
    // required, so the mail is not sent in the clear.
    let plain = sinks::smtp(None).await;
    let mut e2 = email(plain.addr, SmtpTls::Starttls);
    e2.ca = e.ca.clone();
    s.email = Some(e2);
    let err = Sink::with_env(&s, None, &env)
        .unwrap()
        .send(&alert(6))
        .await
        .unwrap_err();
    assert!(matches!(err, AlertError::Mail(_)), "{err}");
    assert!(
        err.to_string().contains("STARTTLS is not supported"),
        "{err}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let got = plain.got.lock().unwrap();
    assert!(
        got.iter().all(|m| m.data.is_empty() && m.auth.is_none()),
        "{got:?}"
    );

    // A missing password variable is a settings error before any
    // connection.
    let mut e3 = email(srv.addr, SmtpTls::Starttls);
    e3.user = Some("fv".into());
    e3.password_env = Some("FV_NOT_SET".into());
    s.email = Some(e3);
    let err = Sink::with_env(&s, None, &env).unwrap_err();
    assert!(err.to_string().contains("FV_NOT_SET"), "{err}");
}

fn hmac_hex(key: &str, body: &[u8]) -> String {
    use hmac::{KeyInit, Mac};
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()).unwrap();
    m.update(body);
    m.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test]
async fn webhook_posts_signed_json() {
    let srv = sinks::web(None, 204).await;
    let mut s = spec("hook");
    s.webhook = Some(WebhookSink {
        url: format!("http://{}/hooks/fv", srv.addr),
        secret_env: Some("FV_HOOK".into()),
        ca: None,
    });
    let sink = Sink::with_env(&s, None, &env).unwrap();
    sink.send(&alert(8)).await.unwrap();
    let p = srv.got.lock().unwrap()[0].clone();
    assert!(
        p.head.starts_with("POST /hooks/fv HTTP/1.1\r\n"),
        "{}",
        p.head
    );
    assert_eq!(
        p.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(p.header("x-ferovault-change").as_deref(), Some("8"));
    let sig = format!("sha256={}", hmac_hex("hook-key", &p.body));
    assert_eq!(p.header("x-ferovault-signature"), Some(sig));
    let j: serde_json::Value = serde_json::from_slice(&p.body).unwrap();
    assert_eq!(j["id"], 8);
    assert_eq!(j["rule"], "news");
    assert_eq!(j["url"], "https://news.example/a?x=<1>&y");
    assert_eq!(j["at"], "2026-01-02T03:12:05Z");
    assert_eq!(j["ratio"], 0.25);
    assert_eq!(j["diff"], alert(8).diff);
    assert_eq!(j["link"], "https://fv.lan:8443/changes/8");
    assert_eq!(j["visual"], serde_json::Value::Null);

    // Control: an error answer is a failed send (the crawler retries it).
    *srv.status.lock().unwrap() = 500;
    let err = sink.send(&alert(9)).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "webhook: answered 500 Internal Server Error"
    );
    assert_eq!(srv.got.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn webhook_over_https_checks_the_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let t = sinks::tls();
    let srv = sinks::web(Some(t.acceptor.clone()), 200).await;
    let mut w = WebhookSink {
        url: format!("https://localhost:{}/x", srv.addr.port()),
        secret_env: None,
        ca: Some(sinks::ca_file(&t, dir.path())),
    };
    let mut s = spec("hook");
    s.webhook = Some(w.clone());
    Sink::with_env(&s, None, &env)
        .unwrap()
        .send(&alert(1))
        .await
        .unwrap();
    assert_eq!(srv.got.lock().unwrap().len(), 1);
    assert_eq!(
        srv.got.lock().unwrap()[0].header("x-ferovault-signature"),
        None
    );
    // Control: without the private CA the POST never arrives.
    w.ca = None;
    s.webhook = Some(w);
    let err = Sink::with_env(&s, None, &env)
        .unwrap()
        .send(&alert(2))
        .await
        .unwrap_err();
    assert!(matches!(err, AlertError::Http(_)), "{err}");
    assert!(
        err.to_string()
            .contains("invalid peer certificate: UnknownIssuer"),
        "{err}"
    );
    assert_eq!(srv.got.lock().unwrap().len(), 1);
}

/// `<pri>1 time - ferovault pid change - BOM text`, split.
fn rfc5424(m: &[u8]) -> (String, String) {
    let s = String::from_utf8(m.to_vec()).unwrap();
    let (head, text) = s.split_once('\u{FEFF}').unwrap();
    (head.to_owned(), text.to_owned())
}

#[tokio::test]
async fn syslog_over_udp() {
    let (addr, sock) = sinks::syslog_udp().await;
    let mut s = spec("syslog");
    s.syslog = Some(SyslogSink {
        address: Some(format!("udp://{addr}")),
        facility: Some("local3".into()),
    });
    Sink::new(&s, None).unwrap().send(&alert(2)).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (head, text) = rfc5424(&buf[..n]);
    // local3 = 19, notice = 5: 19 * 8 + 5.
    assert_eq!(
        head,
        format!(
            "<157>1 2026-01-02T03:06:05Z - ferovault {} change - ",
            std::process::id()
        )
    );
    assert_eq!(
        text,
        "https://news.example/a?x=<1>&y changed 25.0% (rule \"news\") \
         https://fv.lan:8443/changes/2: changed 25.0% (4 of 16 words), significant | \
         @ #stock | - Sold out | + In stock"
    );
}

#[tokio::test]
async fn syslog_over_tcp_is_framed_and_long_text_is_cut() {
    let (addr, mut rx) = sinks::syslog_tcp().await;
    let mut s = spec("syslog");
    s.syslog = Some(SyslogSink {
        address: Some(format!("tcp://{addr}")),
        facility: None,
    });
    let sink = Sink::new(&s, None).unwrap();
    let mut long = alert(1);
    long.diff = format!("+ {}\n", "wörd ".repeat(1000));
    sink.send(&alert(1)).await.unwrap();
    sink.send(&long).await.unwrap();
    let a = rx.recv().await.unwrap();
    let b = rx.recv().await.unwrap();
    assert_eq!((a.len(), b.len()), (1, 1));
    // daemon = 3: 3 * 8 + 5.
    assert!(rfc5424(&a[0]).0.starts_with("<29>1 "));
    assert!(b[0].len() <= 2048, "{}", b[0].len());
    // Cut at the last whole character that fits: a prefix of the full
    // text, and one character more would not fit.
    let (head, text) = rfc5424(&b[0]);
    let full = format!(
        "{} https://fv.lan:8443/changes/1: + {}",
        long.title(),
        "wörd ".repeat(1000).trim_end()
    );
    assert!(full.starts_with(&text), "{text}");
    let next = full[text.len()..].chars().next().unwrap();
    let used = head.len() + '\u{FEFF}'.len_utf8() + text.len();
    assert_eq!(used, b[0].len());
    assert!(used + next.len_utf8() > 2048, "{used} + {next:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn syslog_to_a_unix_socket() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let sock = tokio::net::UnixDatagram::bind(&path).unwrap();
    let mut s = spec("syslog");
    s.syslog = Some(SyslogSink {
        address: Some(format!("unix:{}", path.display())),
        facility: Some("user".into()),
    });
    Sink::new(&s, None).unwrap().send(&alert(0)).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = sock.recv(&mut buf).await.unwrap();
    let m = String::from_utf8(buf[..n].to_vec()).unwrap();
    // user = 1: 1 * 8 + 5, then the time as syslog(3) writes it.
    let want = format!(
        "<13>Jan  2 03:04:05 ferovault[{}]: https://news.example/",
        std::process::id()
    );
    assert!(m.starts_with(&want), "{m}");
}

#[test]
fn rss_feed_is_valid_and_keeps_the_latest() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("changes.xml");
    let mut s = spec("feed");
    s.rss = Some(RssSink {
        file: file.clone(),
        items: Some(2),
        title: Some("Watch & see".into()),
    });
    let sink = Sink::new(&s, Some("https://fv.lan:8443")).unwrap();
    assert!(sink.is_feed());
    assert_eq!(sink.feed_items(), 2);
    // Newest first, as the crawler hands them over.
    sink.write_feed(&[alert(3), alert(2), alert(1)]).unwrap();
    // A second tool reads and validates it.
    let ch = rss::Channel::read_from(&std::fs::read(&file).unwrap()[..]).unwrap();
    assert_eq!(ch.title(), "Watch & see");
    assert_eq!(ch.link(), "https://fv.lan:8443");
    let items = ch.items();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].title(), Some(alert(3).title().as_str()));
    assert_eq!(items[0].link(), Some("https://fv.lan:8443/changes/3"));
    assert_eq!(items[0].guid().unwrap().value(), "ferovault-change-3");
    assert!(!items[0].guid().unwrap().is_permalink());
    assert_eq!(items[0].pub_date(), Some("Fri, 02 Jan 2026 03:07:05 GMT"));
    // The dates are RFC 822 dates, as RSS 2.0 asks.
    for d in std::iter::once(ch.last_build_date().unwrap())
        .chain(items.iter().map(|i| i.pub_date().unwrap()))
    {
        httpdate::parse_http_date(d).unwrap();
    }
    assert_eq!(items[1].guid().unwrap().value(), "ferovault-change-2");
    let d = items[0].description().unwrap();
    assert!(
        d.starts_with("<pre>https://news.example/a?x=&lt;1&gt;&amp;y changed"),
        "{d}"
    );
    assert!(d.contains("- Sold out\n+ In stock"), "{d}");
    // Only the feed is left: no temporary file.
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["changes.xml"]);
    // The feed is not sent item by item.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(rt.block_on(sink.send(&alert(4))).is_err());
}
