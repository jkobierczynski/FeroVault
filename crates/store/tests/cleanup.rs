// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Step 2h: quotas, retention, pins, the trash and the cleanup order. The
//! property: a cleanup preview is exactly what is removed.

use std::collections::{BTreeSet, HashMap};

use ferovault_store::cleanup::{
    CLEAN_AT, Limits, Plan, Policy, Reason, Retention, Scope, ThinStep, WARN_AT, plan,
};
use ferovault_store::{CaptureId, Error, Exchange, Manifest, Store, StoreOptions};
use proptest::prelude::*;

const DAY: i64 = 86_400_000;

fn opts() -> StoreOptions {
    StoreOptions {
        pack_threshold: 1024,
        pack_max: 8192,
        ..StoreOptions::default()
    }
}

fn noise(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

/// One capture to write.
#[derive(Clone, Debug)]
struct Cap {
    page: u8,
    at: i64,
    /// Same number, same page document body.
    doc: u8,
    /// Bytes only this capture has.
    own: usize,
    /// Shared bodies (indexes into a pool).
    shared: Vec<u8>,
    rule: Option<&'static str>,
    collection: Option<&'static str>,
    failed: bool,
}

impl Cap {
    fn new(page: u8, at: i64, doc: u8) -> Self {
        Self {
            page,
            at,
            doc,
            own: 500,
            shared: vec![],
            rule: Some("r"),
            collection: None,
            failed: false,
        }
    }
}

fn page_url(p: u8) -> String {
    format!("https://site.example/p{p}")
}

fn add(store: &Store, c: &Cap) -> Result<CaptureId, Error> {
    let mut b = store.batch();
    let url = page_url(c.page);
    let mut m = Manifest::new(url.clone(), c.at);
    m.rule = c.rule.map(str::to_owned);
    m.collection = c.collection.map(str::to_owned);
    m.failed = c.failed.then(|| "challenge".to_owned());
    let ex = |url: &str, h| Exchange {
        started_at: c.at,
        method: "GET".into(),
        url: url.to_owned(),
        request_headers: vec![],
        request_body: None,
        status: 200,
        response_headers: vec![],
        response_body: Some(h),
        body_note: None,
    };
    let doc = b
        .put(&noise(u32::from(c.page) * 100 + u32::from(c.doc), 300))
        .unwrap();
    m.exchanges.push(ex(&url, doc));
    for s in &c.shared {
        let h = b
            .put(&noise(50_000 + u32::from(*s), 700 + 300 * *s as usize))
            .unwrap();
        m.exchanges.push(ex(&format!("https://cdn.example/{s}"), h));
    }
    let own = b.put(&noise(90_000 + c.at as u32, c.own)).unwrap();
    m.exchanges.push(ex(&format!("{url}/own"), own));
    b.commit(&m)
}

/// Apply a plan and check that it did exactly what it said.
fn apply_checked(store: &Store, p: &Plan) {
    let before = store.stats().unwrap().stored_bytes;
    let a = store.cleanup_apply(p).unwrap();
    let planned: Vec<(CaptureId, u64)> = p.removals.iter().map(|r| (r.capture, r.frees)).collect();
    assert_eq!(
        a.removed, planned,
        "removed exactly the preview, freeing what it said"
    );
    assert!(a.missing.is_empty());
    assert_eq!(a.freed, p.freed);
    assert_eq!(before - store.stats().unwrap().stored_bytes, p.freed);
}

fn rule_quota(q: u64) -> Policy {
    let mut p = Policy::new(100 * DAY);
    p.rules.insert(
        "r".into(),
        Limits {
            quota: Some(q),
            retain: None,
        },
    );
    p
}

fn removed(p: &Plan) -> Vec<(CaptureId, Reason)> {
    p.removals.iter().map(|r| (r.capture, r.reason)).collect()
}

/// Two pages, with every kind of candidate.
struct Order {
    _dir: tempfile::TempDir,
    store: Store,
    a: Vec<CaptureId>,
    b: Vec<CaptureId>,
}

fn order_world(view_a4: bool) -> Order {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    // Page 1: the first capture (kept), a failed one, its duplicate, an
    // old one, and the latest (kept).
    let a1 = Cap::new(1, DAY, 0);
    let mut a2 = Cap::new(1, 2 * DAY, 1);
    a2.failed = true;
    a2.own = 3000;
    let mut a3 = Cap::new(1, 3 * DAY, 1);
    a3.own = 3000;
    let mut a4 = Cap::new(1, 4 * DAY, 2);
    a4.own = 3000;
    let a5 = Cap::new(1, 9 * DAY, 3);
    // Page 2: first, pinned, one viewed never, latest, and one in the trash.
    let b1 = Cap::new(2, DAY, 0);
    let mut b2 = Cap::new(2, 2 * DAY, 1);
    b2.own = 3000;
    let mut b3 = Cap::new(2, 5 * DAY, 2);
    b3.own = 3000;
    let b4 = Cap::new(2, 9 * DAY, 3);
    let mut b5 = Cap::new(2, 7 * DAY, 4);
    b5.own = 3000;
    let a: Vec<CaptureId> = [a1, a2, a3, a4, a5]
        .iter()
        .map(|c| add(&store, c).unwrap())
        .collect();
    let b: Vec<CaptureId> = [b1, b2, b3, b4, b5]
        .iter()
        .map(|c| add(&store, c).unwrap())
        .collect();
    store.pin(b[1]).unwrap();
    store.trash(b[4], 98 * DAY).unwrap();
    if view_a4 {
        // Viewed after page 2's capture was taken: it goes later.
        store.note_view(a[3], 50 * DAY).unwrap();
    }
    Order {
        _dir: dir,
        store,
        a,
        b,
    }
}

#[test]
fn quota_cleanup_follows_the_order_and_keeps_first_latest_and_pinned() {
    let w = order_world(true);
    // A quota far too small: everything that may go goes, in order.
    let p = w.store.cleanup_plan(&rule_quota(1)).unwrap();
    assert_eq!(
        removed(&p),
        [
            (w.b[4], Reason::Trash),
            (w.a[1], Reason::Failed),
            (w.a[2], Reason::Duplicate),
            (w.b[2], Reason::LeastViewed),
            (w.a[3], Reason::LeastViewed),
        ]
    );
    assert!(
        p.removals
            .iter()
            .all(|r| r.scope == Some(Scope::Rule("r".into())))
    );
    assert_eq!(
        p.full,
        [Scope::Rule("r".into())],
        "only kept captures are left"
    );

    // Control: without the view, the older a4 goes before b3.
    let c = order_world(false);
    let p = c.store.cleanup_plan(&rule_quota(1)).unwrap();
    let lrv: Vec<CaptureId> = p
        .removals
        .iter()
        .filter(|r| r.reason == Reason::LeastViewed)
        .map(|r| r.capture)
        .collect();
    assert_eq!(lrv, [c.a[3], c.b[2]]);

    // A quota that needs exactly the first two to go: cleanup stops below
    // 80% of it.
    let all = w.store.cleanup_plan(&rule_quota(1)).unwrap();
    let before = all.usage[0].before;
    let f = |n: usize| all.removals[..n].iter().map(|r| r.frees).sum::<u64>();
    let q = ((before - f(2)) as f64 / WARN_AT) as u64 + 1;
    assert!(
        before as f64 >= CLEAN_AT * q as f64,
        "the test needs cleanup to start"
    );
    assert!(
        (before - f(1)) as f64 >= WARN_AT * q as f64,
        "and one removal not to be enough"
    );
    let p = w.store.cleanup_plan(&rule_quota(q)).unwrap();
    assert_eq!(removed(&p), removed(&all)[..2]);
    assert!(p.full.is_empty() && p.warn.is_empty(), "{p:?}");
    assert_eq!(p.usage[0].after, before - f(2));
    apply_checked(&w.store, &p);
    // Nothing more to do.
    assert!(
        w.store
            .cleanup_plan(&rule_quota(q))
            .unwrap()
            .removals
            .is_empty()
    );

    // Control: between 80% and 95% it only warns.
    let c = order_world(true);
    let before = c.store.cleanup_plan(&rule_quota(1)).unwrap().usage[0].before;
    let p = c
        .store
        .cleanup_plan(&rule_quota((before as f64 / 0.9) as u64))
        .unwrap();
    assert!(p.removals.is_empty());
    assert_eq!(p.warn, [Scope::Rule("r".into())]);
    // Control: no quota, nothing goes.
    let p = c.store.cleanup_plan(&Policy::new(100 * DAY)).unwrap();
    assert!(p.removals.is_empty() && p.usage.is_empty());
}

#[test]
fn a_full_scope_pauses_its_recording_until_there_is_room() {
    let w = order_world(true);
    let p = w.store.cleanup_plan(&rule_quota(1)).unwrap();
    apply_checked(&w.store, &p);
    assert_eq!(w.store.paused(), [Scope::Rule("r".into())]);
    let err = add(&w.store, &Cap::new(3, 10 * DAY, 0)).unwrap_err();
    assert!(
        matches!(&err, Error::Paused(Scope::Rule(r)) if r == "r"),
        "{err}"
    );
    assert_eq!(
        err.to_string(),
        "recording paused: the rule \"r\" quota is full"
    );
    // Another rule still records.
    let mut other = Cap::new(3, 10 * DAY, 0);
    other.rule = Some("s");
    add(&w.store, &other).unwrap();
    // A larger quota: the next cleanup finds room and recording resumes.
    let p = w.store.cleanup_plan(&rule_quota(u64::MAX / 2)).unwrap();
    assert!(p.full.is_empty());
    w.store.cleanup_apply(&p).unwrap();
    assert!(w.store.paused().is_empty());
    add(&w.store, &Cap::new(3, 11 * DAY, 0)).unwrap();
}

fn retain(r: Retention) -> Policy {
    let mut p = Policy::new(100 * DAY);
    p.rules.insert(
        "r".into(),
        Limits {
            quota: None,
            retain: Some(r),
        },
    );
    p
}

fn one_page(caps: &[Cap]) -> (tempfile::TempDir, Store, Vec<CaptureId>) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open_with(dir.path(), opts()).unwrap();
    let ids = caps.iter().map(|c| add(&store, c).unwrap()).collect();
    (dir, store, ids)
}

#[test]
fn retention_last_changed_only_and_thinning() {
    // last = 2 of 4; a pinned one is kept on top and does not count.
    let caps: Vec<Cap> = (0..4)
        .map(|i| Cap::new(1, (i + 1) * DAY, i as u8))
        .collect();
    let (_d, s, ids) = one_page(&caps);
    let p = s.cleanup_plan(&retain(Retention::Last(2))).unwrap();
    assert_eq!(
        removed(&p),
        [(ids[0], Reason::Retention), (ids[1], Reason::Retention)]
    );
    s.pin(ids[0]).unwrap();
    let p = s.cleanup_plan(&retain(Retention::Last(2))).unwrap();
    assert_eq!(removed(&p), [(ids[1], Reason::Retention)]);
    apply_checked(&s, &p);

    // changed-only: documents X X Y Y X keep the 1st, 3rd and 5th.
    let caps: Vec<Cap> = [0, 0, 1, 1, 0]
        .iter()
        .enumerate()
        .map(|(i, d)| Cap::new(1, (i as i64 + 1) * DAY, *d))
        .collect();
    let (_d, s, ids) = one_page(&caps);
    let p = s.cleanup_plan(&retain(Retention::ChangedOnly)).unwrap();
    assert_eq!(
        removed(&p),
        [(ids[1], Reason::Retention), (ids[3], Reason::Retention)]
    );
    apply_checked(&s, &p);
    assert!(
        s.cleanup_plan(&retain(Retention::ChangedOnly))
            .unwrap()
            .removals
            .is_empty()
    );

    // Thinning, worked by hand: all under 2 days, one per 3 days under 10,
    // then one per 30 days. Ages in days at day 100.
    let steps = vec![
        ThinStep {
            within_ms: Some(2 * DAY),
            one_per_ms: None,
        },
        ThinStep {
            within_ms: Some(10 * DAY),
            one_per_ms: Some(3 * DAY),
        },
        ThinStep {
            within_ms: None,
            one_per_ms: Some(30 * DAY),
        },
    ];
    let ages = [70.0, 45.0, 40.0, 8.0, 5.0, 4.0, 3.0, 1.0, 0.5];
    let caps: Vec<Cap> = ages
        .iter()
        .enumerate()
        .map(|(i, a)| Cap::new(1, 100 * DAY - (a * DAY as f64) as i64, i as u8))
        .collect();
    let (_d, s, ids) = one_page(&caps);
    let p = s
        .cleanup_plan(&retain(Retention::Thinning(steps.clone())))
        .unwrap();
    // Day 55 shares the 30-day period 1 with day 30; day 97 shares the
    // 3-day period 32 with day 96. The older of each stays.
    assert_eq!(
        removed(&p),
        [(ids[1], Reason::Retention), (ids[6], Reason::Retention)]
    );
    apply_checked(&s, &p);
    assert!(
        s.cleanup_plan(&retain(Retention::Thinning(steps)))
            .unwrap()
            .removals
            .is_empty(),
        "stable: the same day thins nothing more"
    );

    // The collection's setting applies when the rule has none; the rule's
    // wins when both have one.
    let mut caps: Vec<Cap> = (0..3)
        .map(|i| Cap::new(1, (i + 1) * DAY, i as u8))
        .collect();
    for c in &mut caps {
        c.collection = Some("c");
    }
    let (_d, s, ids) = one_page(&caps);
    let mut p = Policy::new(100 * DAY);
    p.collections.insert(
        "c".into(),
        Limits {
            quota: None,
            retain: Some(Retention::Last(1)),
        },
    );
    assert_eq!(s.cleanup_plan(&p).unwrap().removals.len(), 2);
    p.rules.insert(
        "r".into(),
        Limits {
            quota: None,
            retain: Some(Retention::All),
        },
    );
    assert!(s.cleanup_plan(&p).unwrap().removals.is_empty());
    let _ = ids;
}

#[test]
fn trash_hides_a_capture_and_expires() {
    let caps: Vec<Cap> = (0..3)
        .map(|i| Cap::new(1, (i + 1) * DAY, i as u8))
        .collect();
    let (_d, s, ids) = one_page(&caps);
    s.trash(ids[1], 10 * DAY).unwrap();
    let listed: Vec<CaptureId> = s.captures().unwrap().iter().map(|c| c.id).collect();
    assert_eq!(listed, [ids[0], ids[2]]);
    let found: BTreeSet<CaptureId> = s
        .find("GET", &page_url(1))
        .unwrap()
        .iter()
        .map(|e| e.capture)
        .collect();
    assert_eq!(
        found,
        BTreeSet::from([ids[0], ids[2]]),
        "replay does not see it"
    );
    assert_eq!(s.trashed().unwrap()[0].1, 10 * DAY);
    // Six days later it is still there; at seven days it goes.
    let mut p = Policy::new(16 * DAY);
    assert!(s.cleanup_plan(&p).unwrap().removals.is_empty());
    p.now_ms = 17 * DAY;
    let plan = s.cleanup_plan(&p).unwrap();
    assert_eq!(removed(&plan), [(ids[1], Reason::TrashExpired)]);
    // Restored, it is a normal capture again.
    s.restore(ids[1]).unwrap();
    assert!(s.cleanup_plan(&p).unwrap().removals.is_empty());
    assert_eq!(s.captures().unwrap().len(), 3);
    // Emptying the trash deletes at once.
    s.trash(ids[2], 17 * DAY).unwrap();
    assert!(s.empty_trash().unwrap().bytes_released > 0);
    assert!(s.capture(ids[2]).is_err());
    // A pinned page's captures are all pinned.
    s.pin_page(&page_url(1)).unwrap();
    assert!(s.is_pinned(ids[0]).unwrap());
    assert_eq!(
        s.cleanup_plan(&retain(Retention::Last(1)))
            .unwrap()
            .removals
            .len(),
        0
    );
    s.unpin_page(&page_url(1)).unwrap();
    assert_eq!(
        s.cleanup_plan(&retain(Retention::Last(1)))
            .unwrap()
            .removals
            .len(),
        1
    );
}

#[test]
fn an_index_from_before_cleanup_learns_rule_collection_and_document() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cap::new(1, DAY, 0);
    c.collection = Some("c");
    {
        let s = Store::open_with(dir.path(), opts()).unwrap();
        add(&s, &c).unwrap();
        add(&s, &Cap::new(1, 2 * DAY, 0)).unwrap();
    }
    // Turn the index back into schema 2.
    {
        let db = rusqlite::Connection::open(dir.path().join("index.sqlite")).unwrap();
        db.execute_batch(
            "DROP TABLE marks; DROP TABLE page_pins;
             ALTER TABLE captures DROP COLUMN rule;
             ALTER TABLE captures DROP COLUMN collection;
             ALTER TABLE captures DROP COLUMN failed;
             ALTER TABLE captures DROP COLUMN doc;
             ALTER TABLE captures DROP COLUMN meta;
             PRAGMA user_version = 2;",
        )
        .unwrap();
    }
    let s = Store::open_with(dir.path(), opts()).unwrap();
    let snap = s.cleanup_snapshot().unwrap();
    assert_eq!(snap.entries[0].rule.as_deref(), Some("r"));
    assert_eq!(snap.entries[0].collection.as_deref(), Some("c"));
    assert!(snap.entries[0].doc.is_some());
    assert_eq!(snap.entries[0].doc, snap.entries[1].doc, "same document");
    // Control: the fresh index has the same.
    let dir2 = tempfile::tempdir().unwrap();
    let s2 = Store::open_with(dir2.path(), opts()).unwrap();
    add(&s2, &c).unwrap();
    let e2 = &s2.cleanup_snapshot().unwrap().entries[0];
    assert_eq!(
        (&e2.rule, &e2.collection, e2.doc),
        (
            &snap.entries[0].rule,
            &snap.entries[0].collection,
            snap.entries[0].doc
        )
    );
}

// ------------------------------------------------------------ property

fn cap_strategy() -> impl Strategy<Value = Cap> {
    (
        0u8..3,
        1i64..60,
        0u8..3,
        100usize..3000,
        proptest::collection::vec(0u8..5, 0..3),
        0usize..3,
        0usize..2,
        proptest::bool::weighted(0.15),
    )
        .prop_map(|(page, day, doc, own, shared, rule, coll, failed)| Cap {
            page,
            at: day * DAY,
            doc,
            own,
            shared,
            rule: [None, Some("r"), Some("s")][rule],
            collection: [None, Some("c")][coll],
            failed,
        })
}

#[derive(Clone, Debug)]
struct Marks {
    pin: Vec<usize>,
    trash: Vec<(usize, i64)>,
    view: Vec<(usize, i64)>,
    pin_page: Option<u8>,
}

fn marks_strategy() -> impl Strategy<Value = Marks> {
    (
        proptest::collection::vec(0usize..40, 0..3),
        proptest::collection::vec((0usize..40, 50i64..100), 0..3),
        proptest::collection::vec((0usize..40, 1i64..100), 0..6),
        proptest::option::weighted(0.2, 0u8..3),
    )
        .prop_map(|(pin, trash, view, pin_page)| Marks {
            pin,
            trash,
            view,
            pin_page,
        })
}

fn retention_strategy() -> impl Strategy<Value = Option<Retention>> {
    prop_oneof![
        Just(None),
        Just(Some(Retention::All)),
        Just(Some(Retention::ChangedOnly)),
        (1u32..4).prop_map(|n| Some(Retention::Last(n))),
        Just(Some(Retention::Thinning(vec![
            ThinStep {
                within_ms: Some(20 * DAY),
                one_per_ms: None
            },
            ThinStep {
                within_ms: None,
                one_per_ms: Some(10 * DAY)
            },
        ]))),
    ]
}

/// Quotas as a share of what the scope uses (None: no quota).
fn share() -> impl Strategy<Value = Option<f64>> {
    proptest::option::weighted(0.7, 0.2f64..1.3)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn the_preview_is_what_is_removed(
        caps in proptest::collection::vec(cap_strategy(), 1..30),
        marks in marks_strategy(),
        rule_ret in retention_strategy(),
        coll_ret in retention_strategy(),
        server in share(),
        rule in share(),
        coll in share(),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_with(dir.path(), opts()).unwrap();
        let ids: Vec<CaptureId> = caps.iter().map(|c| add(&store, c).unwrap()).collect();
        let pick = |i: usize| ids[i % ids.len()];
        for &i in &marks.pin { store.pin(pick(i)).unwrap(); }
        for &(i, at) in &marks.trash { store.trash(pick(i), at * DAY).unwrap(); }
        for &(i, at) in &marks.view { store.note_view(pick(i), at * DAY).unwrap(); }
        if let Some(p) = marks.pin_page { store.pin_page(&page_url(p)).unwrap(); }

        // What each scope uses now, to set quotas as a share of it.
        let mut p = Policy::new(100 * DAY);
        p.server_quota = Some(u64::MAX / 4);
        p.rules.insert("r".into(), Limits { quota: Some(u64::MAX / 4), retain: rule_ret.clone() });
        p.collections.insert("c".into(), Limits { quota: Some(u64::MAX / 4), retain: coll_ret.clone() });
        let used: HashMap<Scope, u64> = store.cleanup_plan(&p).unwrap()
            .usage.iter().map(|u| (u.scope.clone(), u.before)).collect();
        let q = |s: Option<f64>, scope: Scope| s.map(|f| (used[&scope] as f64 * f) as u64 + 1);
        p.server_quota = q(server, Scope::Server);
        p.rules.get_mut("r").unwrap().quota = q(rule, Scope::Rule("r".into()));
        p.collections.get_mut("c").unwrap().quota = q(coll, Scope::Collection("c".into()));

        let snap = store.cleanup_snapshot().unwrap();
        let pl = plan(&snap, &p);
        prop_assert_eq!(&store.cleanup_plan(&p).unwrap(), &pl, "the store plans from its snapshot");

        // Never: a pinned capture; for a quota, a page's first or latest.
        let by_id: HashMap<CaptureId, &ferovault_store::cleanup::Entry> =
            snap.entries.iter().map(|e| (e.id, e)).collect();
        let gone: BTreeSet<CaptureId> = pl.removals.iter().map(|r| r.capture).collect();
        prop_assert_eq!(gone.len(), pl.removals.len(), "each capture once");
        for r in &pl.removals {
            prop_assert!(!by_id[&r.capture].pinned, "pinned {:?}", r);
        }
        let mut pages: HashMap<&str, Vec<&ferovault_store::cleanup::Entry>> = HashMap::new();
        for e in &snap.entries {
            let kept_by_retention = !pl.removals.iter().any(|r| r.capture == e.id
                && matches!(r.reason, Reason::Retention | Reason::TrashExpired));
            if e.trashed_at.is_none() && kept_by_retention {
                pages.entry(e.page_url.as_str()).or_default().push(e);
            }
        }
        for v in pages.values_mut() {
            v.sort_by_key(|e| (e.captured_at, e.id));
            for e in [v[0], v[v.len() - 1]] {
                prop_assert!(!gone.contains(&e.id), "first or latest {} removed", e.id);
            }
        }

        // The preview is what is removed, byte for byte.
        let before = store.stats().unwrap().stored_bytes;
        let a = store.cleanup_apply(&pl).unwrap();
        let planned: Vec<(CaptureId, u64)> = pl.removals.iter().map(|r| (r.capture, r.frees)).collect();
        prop_assert_eq!(&a.removed, &planned);
        prop_assert_eq!(a.freed, pl.freed);
        prop_assert_eq!(before - store.stats().unwrap().stored_bytes, pl.freed);
        prop_assert!(store.check().unwrap().is_ok());

        // Each scope uses what the plan said. A cleaned scope still at 80%
        // or more has nothing left that may go: only pinned captures and
        // each page's first and latest.
        let after = store.cleanup_plan(&p).unwrap();
        let protected: BTreeSet<CaptureId> = pages
            .values()
            .flat_map(|v| [v[0].id, v[v.len() - 1].id])
            .collect();
        for u in &pl.usage {
            let now = after.usage.iter().find(|x| x.scope == u.scope).unwrap();
            prop_assert_eq!(now.before, u.after, "{}", u.scope);
            if u.before as f64 >= CLEAN_AT * u.quota as f64 && u.after as f64 >= WARN_AT * u.quota as f64 {
                let in_scope = |e: &ferovault_store::cleanup::Entry| match &u.scope {
                    Scope::Server => true,
                    Scope::Rule(r) => e.rule.as_deref() == Some(r.as_str()),
                    Scope::Collection(c) => e.collection.as_deref() == Some(c.as_str()),
                };
                let left: Vec<CaptureId> = snap
                    .entries
                    .iter()
                    .filter(|e| in_scope(e) && !gone.contains(&e.id) && !e.pinned)
                    .filter(|e| e.trashed_at.is_some() || !protected.contains(&e.id))
                    .map(|e| e.id)
                    .collect();
                prop_assert!(left.is_empty(), "{} stopped early with {:?} left", u.scope, left);
            }
        }
        // A second cleanup has nothing left to do. (With changed-only, a
        // quota removal between two equal documents can make the later one
        // a repeat, so that setting is left out here.)
        let changed_only = |r: &Option<Retention>| *r == Some(Retention::ChangedOnly);
        if !changed_only(&rule_ret) && !changed_only(&coll_ret) {
            prop_assert!(after.removals.is_empty(), "{:?}", after.removals);
        }
        prop_assert_eq!(store.paused(), pl.full.clone());
    }
}
