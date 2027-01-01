// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2a: the rule file, precedence, criteria and dry runs.

use std::collections::HashMap;

use ferovault_rules::{
    Decision, Error, Facts, Keep, Outcome, Page, Role, RuleId, RuleSet, Sampled, Sampler, Seen,
    Verdict, dry_run,
};
use ferovault_urlnorm::canonical;

fn rules(text: &str) -> RuleSet {
    RuleSet::parse(text).unwrap_or_else(|e| panic!("{e}"))
}

fn decide(set: &RuleSet, url: &str) -> Decision {
    set.decide(&canonical(url).unwrap())
}

fn name(set: &RuleSet, d: &Decision) -> Option<String> {
    d.rule().map(|r| set.rule(r).name.clone())
}

/// The alert example in DESIGN.md, added to the rule example, must load.
#[test]
fn the_design_alert_example_loads() {
    let design =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/DESIGN.md"))
            .unwrap()
            .replace("\r\n", "\n");
    let block = |heading: &str| {
        let start = design.find(heading).unwrap();
        design[start..]
            .split("```toml\n")
            .nth(1)
            .and_then(|b| b.split("```").next())
            .unwrap()
            .to_owned()
    };
    // console_url is a top-level key: it goes before the rule tables.
    let text = block("**Alerts.**") + &block("## Archive rules");
    let set = rules(&text);
    let names: Vec<&str> = set.file().alerts.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "advisories by mail",
            "console",
            "chat",
            "log server",
            "feed"
        ]
    );
    assert_eq!(
        set.file().console_url.as_deref(),
        Some("https://ferovault.lan:8443")
    );
}

/// The example in DESIGN.md must stay a valid rule file.
#[test]
fn the_design_example_loads() {
    let design =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/DESIGN.md"))
            .unwrap()
            // Windows checkouts may have CRLF line ends.
            .replace("\r\n", "\n");
    let start = design.find("## Archive rules").unwrap();
    let block = &design[start..];
    let toml = block
        .split("```toml\n")
        .nth(1)
        .and_then(|b| b.split("```").next())
        .unwrap();
    let set = rules(toml);
    let r = set.rule(RuleId(0));
    assert_eq!(r.name, "Vendor advisories");
    assert_eq!(r.collection.as_deref(), Some("security"));
    assert_eq!(r.criteria.max_size.unwrap().0, 50_000_000);
    assert_eq!(r.crawl.as_ref().unwrap().rate.unwrap().count, 1);
    assert_eq!(r.retain.as_ref().unwrap().keep, Keep::ChangedOnly);
    assert_eq!(r.retain.as_ref().unwrap().quota.unwrap().0, 10_000_000_000);
    assert_eq!(
        decide(&set, "https://www.example.com/advisories/2026/fw-update"),
        Decision::Archive(RuleId(0))
    );
    assert!(matches!(
        decide(&set, "https://www.example.com/advisories/login.html"),
        Decision::Excluded { .. }
    ));
}

#[test]
fn unknown_keys_are_refused() {
    let e = RuleSet::parse(
        "[[rule]]\nname = \"a\"\ninclude = [\"a.example\"]\nincldue = [\"b.example\"]\n",
    )
    .unwrap_err();
    assert!(
        matches!(&e, Error::Syntax(m) if m.contains("incldue")),
        "{e}"
    );
    let e = RuleSet::parse(
        "[[rule]]\nname = \"a\"\ninclude = [\"a.example\"]\n[rule.criteria]\nmax_sise = \"1MB\"\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("max_sise"), "{e}");
    // A bad value inside a known key names the value.
    let e = RuleSet::parse(
        "[[rule]]\nname = \"a\"\ninclude = [\"a.example\"]\n[rule.criteria]\nmax_size = \"50XB\"\n",
    )
    .unwrap_err();
    assert!(e.to_string().contains("XB"), "{e}");
}

#[test]
fn all_problems_are_listed_at_once() {
    let e = RuleSet::parse(
        r#"
never_archive = ["re:("]

[[rule]]
name = "a"
include = ["a.example"]
[rule.criteria]
status = [99]
content_type = ["html"]
language = ["english!"]
selector = "div[["
[rule.retain]
keep = "last"
[rule.crawl]
start = ["https://elsewhere.example/"]
consent_cookie = "no equals sign"
consent_click = "button[["
schedule = "0 3 * * *"
interval_min = "1h"
screenshots = true
[rule.compare]
visual = true

[[rule]]
name = "a"
include = []
[rule.retain]
keep = "thinning"
thinning = [{ one_per = "1d" }, { within = "7d" }]
"#,
    )
    .unwrap_err();
    let Error::Invalid(p) = e else { panic!("{e}") };
    let at: Vec<&str> = p.iter().map(|p| p.at.as_str()).collect();
    for want in [
        "never_archive[0]",
        "rule \"a\": criteria.status[0]",
        "rule \"a\": criteria.content_type[0]",
        "rule \"a\": criteria.language[0]",
        "rule \"a\": criteria.selector",
        "rule \"a\": retain.last",
        "rule \"a\"",
        "rule \"a\": include",
        "rule \"a\": crawl.start[0]",
        "rule \"a\": crawl.consent_cookie",
        "rule \"a\": crawl.consent_click",
        "rule \"a\": compare.visual",
        "rule \"a\": crawl.screenshots",
        "rule \"a\": crawl",
        "rule \"a\": retain.thinning[0]",
        "rule \"a\": retain.thinning[1]",
    ] {
        assert!(at.contains(&want), "missing {want:?} in {p:#?}");
    }
}

#[test]
fn alert_settings_are_checked() {
    let good = r#"
console_url = "https://ferovault.lan:8443"

[[rule]]
name = "news"
include = ["news.example"]

[[alert]]
name = "log"
[alert.console]

[[alert]]
name = "mail"
rules = ["news"]
[alert.email]
smtp = "smtp.example.com:587"
user = "fv"
password_env = "FV_SMTP"
from = "FeroVault <fv@example.com>"
to = ["me@example.com"]

[[alert]]
name = "hook"
[alert.webhook]
url = "https://hooks.example/x"
secret_env = "FV_HOOK"

[[alert]]
name = "syslog"
[alert.syslog]
address = "udp://[::1]:514"
facility = "local3"

[[alert]]
name = "feed"
[alert.rss]
file = "/var/lib/ferovault/changes.xml"
items = 20
"#;
    let set = RuleSet::parse(good).unwrap();
    assert_eq!(set.file().alerts.len(), 5);
    assert_eq!(
        set.file().alerts[1].email.as_ref().unwrap().tls,
        ferovault_rules::SmtpTls::Starttls
    );
    // The same file, with one mistake in each alert.
    let bad = good
        .replace("console_url = \"https://", "console_url = \"ftp://")
        .replace("rules = [\"news\"]", "rules = [\"olds\"]")
        .replace(
            "to = [\"me@example.com\"]",
            "to = [\"me at example.com\"]\ntls = \"none\"",
        )
        .replace("https://hooks.example/x", "hooks.example/x")
        .replace("\"udp://[::1]:514\"", "\"udp://[::1]\"")
        .replace("\"local3\"", "\"local9\"")
        .replace("items = 20", "items = 0")
        .replace(
            "name = \"log\"\n[alert.console]",
            "name = \"log\"\n[alert.console]\n[alert.rss]\nfile = \"x\"",
        )
        + "\n[[alert]]\nname = \"hook\"\n";
    let Error::Invalid(p) = RuleSet::parse(&bad).unwrap_err() else {
        panic!()
    };
    let at: Vec<&str> = p.iter().map(|p| p.at.as_str()).collect();
    let want = [
        "console_url",
        "alert \"log\"",
        "alert \"mail\": rules[0]",
        "alert \"mail\": email.to[0]",
        "alert \"mail\": email.tls",
        "alert \"hook\": webhook.url",
        "alert \"syslog\": syslog.address",
        "alert \"syslog\": syslog.facility",
        "alert \"feed\": rss.items",
        // The second "hook": the name is used twice, and it has no sink.
        "alert \"hook\"",
    ];
    for w in want {
        assert!(at.contains(&w), "missing {w:?} in {p:#?}");
    }
    assert_eq!(
        at.iter().filter(|a| **a == "alert \"hook\"").count(),
        2,
        "{p:#?}"
    );
    assert_eq!(p.len(), want.len() + 1, "{p:#?}");
    // An unknown key in a sink table is refused.
    let typo = good.replace("secret_env", "secret");
    assert!(
        RuleSet::parse(&typo)
            .unwrap_err()
            .to_string()
            .contains("secret")
    );
}

#[test]
fn precedence() {
    let set = rules(
        r#"
never_archive = ["**/logout*"]

[[rule]]
name = "docs"
include = ["https://docs.example/**"]
exclude = ["**/private/**"]

[[rule]]
name = "off"
enabled = false
include = ["https://**"]

[[rule]]
name = "everything"
include = ["https://**"]
"#,
    );
    // The never-archive list always wins.
    assert!(matches!(
        decide(&set, "https://docs.example/logout"),
        Decision::NeverArchive { .. }
    ));
    // The first rule whose include matches decides.
    let d = decide(&set, "https://docs.example/guide");
    assert_eq!(name(&set, &d).as_deref(), Some("docs"));
    // Its exclude ends the search: "everything" is not asked.
    let d = decide(&set, "https://docs.example/private/plan");
    assert!(
        matches!(d, Decision::Excluded { ref pattern, .. } if pattern == "**/private/**"),
        "{d:?}"
    );
    assert_eq!(name(&set, &d).as_deref(), Some("docs"));
    // A disabled rule is skipped.
    let d = decide(&set, "https://other.example/");
    assert_eq!(name(&set, &d).as_deref(), Some("everything"));
    // Nothing covers plain http here.
    assert_eq!(decide(&set, "http://other.example/"), Decision::NoRule);
    assert!(set.may_archive_site(&canonical("https://anything.example/").unwrap()));
    assert!(
        !rules("[[rule]]\nname = \"a\"\ninclude = [\"a.example\"]\n")
            .may_archive_site(&canonical("https://b.example/").unwrap())
    );
}

fn page<'a>(html: &'a str, lang: Option<&'a str>) -> Facts<'a> {
    Facts {
        status: 200,
        content_type: Some("text/html; charset=utf-8"),
        size: Some(html.len() as u64),
        page: Some(Page {
            html,
            content_language: lang,
        }),
        ..Facts::default()
    }
}

fn rejected(v: &Verdict) -> &'static str {
    match v {
        Verdict::Reject { criterion, .. } => criterion,
        other => panic!("not rejected: {other:?}"),
    }
}

#[test]
fn criteria() {
    let set = rules(
        r#"
[[rule]]
name = "r"
include = ["a.example"]
[rule.criteria]
content_type = ["text/html", "image/*"]
status = [200]
max_size = "1KB"
min_size = "10"
language = ["en"]
text_any = ["firmware", "CVE-"]
selector = "article"
max_depth = 2
modified_after = 2026-01-01
"#,
    );
    let r = RuleId(0);
    let good = "<html lang=en-GB><article>New firmware</article></html>";
    assert_eq!(set.check(r, &page(good, None), Role::Main), Verdict::Keep);
    // Each criterion on its own.
    let mut f = page(good, None);
    f.status = 404;
    assert_eq!(rejected(&set.check(r, &f, Role::Main)), "status");
    let mut f = page(good, None);
    f.content_type = Some("application/pdf");
    assert_eq!(rejected(&set.check(r, &f, Role::Main)), "content_type");
    let mut f = page(good, None);
    f.size = Some(5);
    assert_eq!(rejected(&set.check(r, &f, Role::Main)), "min_size");
    let mut f = page(good, None);
    f.size = Some(5000);
    assert!(matches!(
        set.check(r, &f, Role::Main),
        Verdict::KeepWithoutBody(_)
    ));
    let mut f = page(good, None);
    f.depth = Some(3);
    assert_eq!(rejected(&set.check(r, &f, Role::Main)), "max_depth");
    let mut f = page(good, None);
    f.last_modified = Some("Wed, 31 Dec 2025 23:59:59 GMT");
    assert_eq!(rejected(&set.check(r, &f, Role::Main)), "modified_after");
    f.last_modified = Some("Thu, 01 Jan 2026 00:00:00 GMT");
    assert_eq!(set.check(r, &f, Role::Main), Verdict::Keep);
    // Language: the header first, then <html lang>; unknown passes.
    assert_eq!(
        rejected(&set.check(r, &page(good, Some("de")), Role::Main)),
        "language"
    );
    let nl = "<html lang=nl><article>firmware</article></html>";
    assert_eq!(
        rejected(&set.check(r, &page(nl, None), Role::Main)),
        "language"
    );
    assert_eq!(
        set.check(r, &page("<article>firmware</article>", None), Role::Main),
        Verdict::Keep
    );
    // Text: case does not matter; scripts do not count.
    assert_eq!(
        set.check(
            r,
            &page("<article>see cve-2026-1</article>", None),
            Role::Main
        ),
        Verdict::Keep
    );
    let hidden = "<article>nothing</article><script>firmware</script>";
    assert_eq!(
        rejected(&set.check(r, &page(hidden, None), Role::Main)),
        "text_any"
    );
    assert_eq!(
        rejected(&set.check(r, &page("<p>firmware</p>", None), Role::Main)),
        "selector"
    );
    // A requisite of a kept page: only the size limit applies.
    let css = Facts {
        status: 200,
        content_type: Some("text/css"),
        size: Some(100),
        ..Facts::default()
    };
    assert_eq!(rejected(&set.check(r, &css, Role::Main)), "content_type");
    assert_eq!(set.check(r, &css, Role::Requisite), Verdict::Keep);
    let big = Facts {
        size: Some(5000),
        ..css
    };
    assert!(matches!(
        set.check(r, &big, Role::Requisite),
        Verdict::KeepWithoutBody(_)
    ));
}

#[test]
fn replay_settings_come_from_the_deciding_rule() {
    let set = rules(
        r#"
[[rule]]
name = "shop"
include = ["shop.example"]
exclude = ["**/cart*"]
[rule.replay]
ignore_params = ["sid"]
freeze_clock = false

[[rule]]
name = "rest"
include = ["**"]
"#,
    );
    let n = |u: &str| canonical(u).unwrap();
    let (id, r) = set.replay_for(&n("https://shop.example/p")).unwrap();
    assert_eq!(
        (id, r.ignore_params.clone(), r.freeze_clock),
        (RuleId(0), vec!["sid".to_owned()], Some(false))
    );
    assert!(set.replay_for(&n("https://shop.example/cart")).is_none());
    assert!(set.replay_for(&n("https://news.example/")).is_none());
}

/// A fake site for sample crawls.
struct Site(
    HashMap<String, (u16, &'static str, String, Vec<String>)>,
    Vec<String>,
);

impl Sampler for Site {
    fn fetch(&mut self, url: &str) -> Option<Sampled> {
        self.1.push(url.to_owned());
        let (status, ct, body, links) = self.0.get(url)?.clone();
        Some(Sampled {
            status,
            content_type: Some(ct.into()),
            size: body.len() as u64,
            html: ct.starts_with("text/html").then(|| body.clone()),
            links,
            ..Sampled::default()
        })
    }
}

#[test]
fn dry_run_lists_matches_and_the_deciding_rule() {
    let set = rules(
        r#"
never_archive = ["**/logout*"]

[[rule]]
name = "news front page"
include = ["https://news.example/"]

[[rule]]
name = "news"
include = ["https://news.example/**"]
exclude = ["**?*sort=*"]
[rule.criteria]
status = [200]
[rule.crawl]
start = ["https://news.example/"]
depth = 1
max_pages = 500
"#,
    );
    let seen = |u: &str, status, size| Seen {
        url: u.into(),
        status,
        content_type: Some("text/html".into()),
        size: Some(size),
    };
    let r = dry_run(
        &set,
        "news",
        vec![
            seen("https://news.example/", 200, 100),
            seen("https://news.example/a", 200, 1000),
            seen("https://news.example/b?sort=new", 200, 10),
            seen("https://news.example/gone", 404, 10),
            seen("https://news.example/logout", 200, 10),
            seen("https://other.example/x", 200, 10),
        ],
        None,
    )
    .unwrap();
    let rows: Vec<(String, Option<String>, Outcome)> = r
        .rows
        .iter()
        .map(|x| (x.url.clone(), x.deciding_rule.clone(), x.outcome.clone()))
        .collect();
    let news = Some("news".to_owned());
    assert_eq!(
        rows,
        vec![
            (
                "https://news.example/".into(),
                Some("news front page".into()),
                Outcome::OtherRule
            ),
            (
                "https://news.example/a".into(),
                news.clone(),
                Outcome::Archived
            ),
            (
                "https://news.example/b?sort=new".into(),
                news.clone(),
                Outcome::Excluded("**?*sort=*".into())
            ),
            (
                "https://news.example/gone".into(),
                news.clone(),
                Outcome::Rejected {
                    criterion: "status",
                    detail: "status 404 is not in [200]".into()
                }
            ),
            (
                "https://news.example/logout".into(),
                None,
                Outcome::NeverArchive("**/logout*".into())
            ),
        ],
        "other.example is not covered by the rule, so it is not listed"
    );
    assert_eq!((r.archived, r.archived_bytes), (1, 1000));
    assert!(dry_run(&set, "nope", vec![], None).is_err());

    // A sample crawl, from the start URL to depth 1, within budget.
    let mut pages = HashMap::new();
    let html = |links: &[&str]| -> (u16, &'static str, String, Vec<String>) {
        (
            200,
            "text/html",
            "x".repeat(2000),
            links.iter().map(|s| s.to_string()).collect(),
        )
    };
    pages.insert(
        "https://news.example/".to_owned(),
        html(&[
            "https://news.example/1",
            "https://news.example/2",
            "https://elsewhere.example/",
            "https://news.example/3?sort=a",
        ]),
    );
    pages.insert(
        "https://news.example/1".to_owned(),
        html(&["https://news.example/deeper"]),
    );
    pages.insert(
        "https://news.example/2".to_owned(),
        (404, "text/html", "nf".into(), vec![]),
    );
    let mut site = Site(pages, Vec::new());
    // Without the "news front page" rule, so the start URL belongs to
    // "news".
    let set2 = rules(
        r#"
[[rule]]
name = "news"
include = ["https://news.example/**"]
exclude = ["**?*sort=*"]
[rule.criteria]
status = [200]
[rule.crawl]
start = ["https://news.example/"]
depth = 1
max_pages = 500
"#,
    );
    let r = dry_run(&set2, "news", vec![], Some((&mut site, 10))).unwrap();
    let s = r.sample.unwrap();
    // Fetched: /, /1, /2. Not /deeper (depth 2), not elsewhere (other
    // host), not /3?sort (excluded).
    assert_eq!(
        site.1,
        vec![
            "https://news.example/",
            "https://news.example/1",
            "https://news.example/2"
        ]
    );
    assert_eq!((s.fetched, s.kept, s.kept_bytes, s.found), (3, 2, 4000, 3));
    assert_eq!(s.estimated_pages, 500);
    assert_eq!(s.estimated_bytes, 4000 / 3 * 500);
    // The budget is respected.
    let mut site = Site(site.0, Vec::new());
    let r = dry_run(&set2, "news", vec![], Some((&mut site, 1))).unwrap();
    assert_eq!(r.sample.unwrap().fetched, 1);
}
