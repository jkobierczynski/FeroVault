// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! `ferovault cleanup`: the rule file's quotas and retention as a store
//! cleanup policy, and the preview and apply commands.

use ferovault_rules::{Keep, Retain, RulesFile};
use ferovault_store::cleanup::{Limits, Plan, Policy, Retention, ThinStep};
use ferovault_store::{GcOptions, Store};

fn ms(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

fn retention(r: &Retain) -> Retention {
    match r.keep {
        Keep::All => Retention::All,
        Keep::ChangedOnly => Retention::ChangedOnly,
        Keep::Last => Retention::Last(r.last.unwrap_or(1)),
        Keep::Thinning => {
            let steps = if r.thinning.is_empty() {
                ferovault_rules::ThinStep::defaults()
            } else {
                r.thinning.clone()
            };
            Retention::Thinning(
                steps
                    .iter()
                    .map(|s| ThinStep {
                        within_ms: s.within.map(|w| ms(w.0)),
                        one_per_ms: s.one_per.map(|p| ms(p.0)),
                    })
                    .collect(),
            )
        }
    }
}

/// The policy a rule file asks for, at `now_ms`.
///
/// A rule's `[rule.retain]` sets its retention unless `keep` is `"all"`
/// (the default): then the rule follows its collection's retention, and
/// only its `quota` counts.
pub fn policy(f: &RulesFile, now_ms: i64) -> Policy {
    let mut p = Policy::new(now_ms);
    p.server_quota = f.quota.map(|q| q.0);
    for c in &f.collections {
        p.collections.insert(
            c.name.clone(),
            Limits {
                quota: c.quota.map(|q| q.0),
                retain: c.retain.as_ref().map(retention),
            },
        );
    }
    for r in &f.rules {
        if let Some(rt) = &r.retain {
            p.rules.insert(
                r.name.clone(),
                Limits {
                    quota: rt.quota.map(|q| q.0),
                    retain: (rt.keep != Keep::All).then(|| retention(rt)),
                },
            );
        }
    }
    p
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, ms)
}

fn show(p: &Plan) {
    for u in &p.usage {
        println!(
            "{}: {} of {} bytes ({:.1}%), {} after ({:.1}%)",
            u.scope,
            u.before,
            u.quota,
            u.before as f64 * 100.0 / u.quota.max(1) as f64,
            u.after,
            u.after as f64 * 100.0 / u.quota.max(1) as f64,
        );
    }
    for r in &p.removals {
        let scope = r
            .scope
            .as_ref()
            .map(|s| format!(" for {s}"))
            .unwrap_or_default();
        println!(
            "remove {} ({}{scope}, frees {} bytes) {}",
            r.capture, r.reason, r.frees, r.page_url
        );
    }
    println!("{} capture(s), {} bytes", p.removals.len(), p.freed);
    for s in &p.warn {
        println!("warning: {s} is at 80% of its quota or more");
    }
    for s in &p.full {
        println!(
            "full: {s}: only pinned captures and each page's first and latest are left; recording pauses"
        );
    }
}

/// `cleanup preview` and `cleanup apply`.
pub fn run(rules: &str, dir: &str, apply: bool) -> Result<(), String> {
    let set = ferovault_rules::RuleSet::load(rules).map_err(|e| format!("{rules}: {e}"))?;
    let store = Store::open(dir).map_err(|e| format!("{dir}: {e}"))?;
    let plan = store
        .cleanup_plan(&policy(set.file(), now_ms()))
        .map_err(|e| e.to_string())?;
    show(&plan);
    if apply {
        let a = store.cleanup_apply(&plan).map_err(|e| e.to_string())?;
        let gc = store.gc(&GcOptions::default()).map_err(|e| e.to_string())?;
        println!(
            "removed {} capture(s), released {} bytes; gc reclaimed {} bytes",
            a.removed.len(),
            a.freed,
            gc.loose_bytes + gc.pack_bytes
        );
        if !a.missing.is_empty() {
            println!("already gone: {:?}", a.missing);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_file_becomes_a_policy() {
        let set = ferovault_rules::RuleSet::parse(
            r#"
quota = "1GB"
[[collection]]
name = "c"
quota = "100MB"
retain.keep = "changed-only"
[[rule]]
name = "a"
collection = "c"
include = ["a.example"]
[rule.retain]
quota = "10MB"
[[rule]]
name = "b"
include = ["b.example"]
[rule.retain]
keep = "thinning"
[[rule]]
name = "d"
include = ["d.example"]
[rule.retain]
keep = "last"
last = 3
"#,
        )
        .unwrap();
        let p = policy(set.file(), 5);
        assert_eq!(p.now_ms, 5);
        assert_eq!(p.server_quota, Some(1_000_000_000));
        assert_eq!(
            p.collections["c"],
            Limits {
                quota: Some(100_000_000),
                retain: Some(Retention::ChangedOnly)
            }
        );
        // keep = "all" (the default): the collection's retention applies.
        assert_eq!(
            p.rules["a"],
            Limits {
                quota: Some(10_000_000),
                retain: None
            }
        );
        let d = 86_400_000;
        assert_eq!(
            p.rules["b"].retain,
            Some(Retention::Thinning(vec![
                ThinStep {
                    within_ms: Some(7 * d),
                    one_per_ms: None
                },
                ThinStep {
                    within_ms: Some(30 * d),
                    one_per_ms: Some(d)
                },
                ThinStep {
                    within_ms: None,
                    one_per_ms: Some(30 * d)
                },
            ]))
        );
        assert_eq!(p.rules["d"].retain, Some(Retention::Last(3)));
    }
}
