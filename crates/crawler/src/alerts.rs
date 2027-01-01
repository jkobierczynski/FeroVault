// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Sending significant changes to the rule file's `[[alert]]` sinks.
//!
//! - A change goes to a sink when it is at or above its rule's `alert_at`
//!   and the sink listens to that rule (`rules`, or every rule).
//! - What was sent is kept per change and sink, so a change is sent once.
//!   A failed send is tried again at the next dispatch, up to
//!   [`MAX_ALERT_TRIES`] times.
//! - A sink added later starts with the changes after it was first seen.
//! - An RSS sink is rewritten with its latest alerts instead.

use ferovault_compare::alert::{Alert, Sink};
use ferovault_rules::AlertSpec;

use crate::queue::StoredChange;
use crate::{Crawler, Error, now_ms};

/// Tries per change and sink before it is given up.
pub const MAX_ALERT_TRIES: u32 = 5;

/// What a dispatch did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertReport {
    /// Alerts delivered.
    pub sent: u64,
    /// Alerts that failed and will be tried again.
    pub failed: u64,
    /// Alerts that failed for the last time.
    pub given_up: u64,
}

fn to_alert(c: &StoredChange, console_url: Option<&str>) -> Alert {
    Alert {
        id: c.id,
        rule: c.rule.clone(),
        url: c.change.url.clone(),
        at_ms: c.change.at_ms,
        ratio: c.change.ratio,
        diff: c.change.diff.clone(),
        structure: c.change.structure.clone(),
        visual: c.change.visual.clone(),
        link: Alert::link_for(console_url, c.id),
    }
}

impl Crawler {
    /// Send every significant change not yet sent. Runs at the end of
    /// each crawl run; call it again to retry failed sends sooner.
    pub async fn send_alerts(&self) -> Result<AlertReport, Error> {
        let file = self.rules.file();
        let console = file.console_url.as_deref();
        let mut rep = AlertReport::default();
        for spec in &file.alerts {
            let since = self.queue.alert_since(&spec.name)?;
            let pending: Vec<StoredChange> = self
                .queue
                .pending_alerts(&spec.name, since, MAX_ALERT_TRIES)?
                .into_iter()
                .filter(|c| spec.rules.is_empty() || spec.rules.contains(&c.rule))
                .collect();
            if pending.is_empty() {
                continue;
            }
            let sink = match Sink::new(spec, console) {
                Ok(s) => s,
                Err(e) => {
                    let e = e.to_string();
                    for c in &pending {
                        self.note_alert(spec, c, Err(&e), &mut rep)?;
                    }
                    continue;
                }
            };
            if sink.is_feed() {
                // Newest first: the new ones, then those already in it.
                let mut items: Vec<Alert> =
                    pending.iter().rev().map(|c| to_alert(c, console)).collect();
                for c in self.queue.sent_alerts(&spec.name, sink.feed_items())? {
                    items.push(to_alert(&c, console));
                }
                let r = sink.write_feed(&items).map_err(|e| e.to_string());
                for c in &pending {
                    self.note_alert(
                        spec,
                        c,
                        r.as_ref().map(|_| ()).map_err(String::as_str),
                        &mut rep,
                    )?;
                }
            } else {
                for c in &pending {
                    let r = sink
                        .send(&to_alert(c, console))
                        .await
                        .map_err(|e| e.to_string());
                    self.note_alert(
                        spec,
                        c,
                        r.as_ref().map(|_| ()).map_err(String::as_str),
                        &mut rep,
                    )?;
                }
            }
        }
        Ok(rep)
    }

    fn note_alert(
        &self,
        spec: &AlertSpec,
        c: &StoredChange,
        r: Result<(), &str>,
        rep: &mut AlertReport,
    ) -> Result<(), Error> {
        let tries = self.queue.note_alert(c.id, &spec.name, r, now_ms())?;
        match r {
            Ok(()) => rep.sent += 1,
            Err(e) if tries >= MAX_ALERT_TRIES => {
                tracing::error!(alert = %spec.name, change = c.id, url = %c.change.url, error = e, "alert given up after {tries} tries");
                rep.given_up += 1;
            }
            Err(e) => {
                tracing::warn!(alert = %spec.name, change = c.id, url = %c.change.url, error = e, tries, "alert not sent; tried again later");
                rep.failed += 1;
            }
        }
        Ok(())
    }

    /// The latest alerts for the console (its `[alert.console]` sinks),
    /// newest first.
    pub fn notices(&self, limit: usize) -> Result<Vec<Alert>, Error> {
        let file = self.rules.file();
        let mut out: Vec<Alert> = Vec::new();
        for spec in file.alerts.iter().filter(|a| a.console.is_some()) {
            for c in self.queue.sent_alerts(&spec.name, limit)? {
                if !out.iter().any(|a| a.id == c.id) {
                    out.push(to_alert(&c, file.console_url.as_deref()));
                }
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.id));
        out.truncate(limit);
        Ok(out)
    }

    /// What was tried for one alert sink, oldest change first.
    pub fn alert_log(&self, sink: &str) -> Result<Vec<crate::queue::AlertLog>, Error> {
        Ok(self.queue.alert_log(sink)?)
    }
}
