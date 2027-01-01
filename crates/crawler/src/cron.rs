// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Cron schedules: when is the next run?
//!
//! Five fields (minute, hour, day of month, month, day of week) with `*`,
//! lists, ranges, steps and names, or `@hourly` and the like. As in Vixie
//! cron, when both day fields are restricted a day matches if either
//! matches. Times are wall-clock times in a time zone. A time that does not
//! exist (the hour skipped in spring) runs at the same clock time after the
//! change; a time that happens twice (autumn) runs once, the first time.

use jiff::civil::{Date, DateTime, Time};
use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};

/// A parsed cron schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    days_star: bool,
    weekdays_star: bool,
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

fn field(f: &str, lo: u32, hi: u32, names: &[&str], first: u32) -> Result<u64, String> {
    let value = |v: &str| -> Result<u32, String> {
        if let Some(i) = names.iter().position(|n| n.eq_ignore_ascii_case(v)) {
            return Ok(i as u32 + first);
        }
        let n: u32 = v.parse().map_err(|_| format!("{v:?} is not a number"))?;
        if n < lo || n > hi {
            return Err(format!("{n} is outside {lo}-{hi}"));
        }
        Ok(n)
    };
    let mut bits = 0u64;
    for part in f.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (
                r,
                s.parse::<u32>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("bad step {s:?}"))?,
            ),
            None => (part, 1),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            (value(a)?, value(b)?)
        } else {
            let a = value(range)?;
            // "5/10" means 5, 15, 25 ... up to the end.
            (a, if part.contains('/') { hi } else { a })
        };
        if a > b {
            return Err(format!("range {a}-{b} runs backwards"));
        }
        let mut v = a;
        while v <= b {
            bits |= 1 << v;
            v += step;
        }
    }
    Ok(bits)
}

impl Cron {
    /// Parse a schedule (as checked by the rules crate).
    pub fn parse(s: &str) -> Result<Self, String> {
        let t = s.trim();
        let expanded = match t {
            "@hourly" => "0 * * * *",
            "@daily" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            _ if t.starts_with('@') => return Err(format!("unknown schedule {t:?}")),
            _ => t,
        };
        let f: Vec<&str> = expanded.split_whitespace().collect();
        if f.len() != 5 {
            return Err(format!("{s:?} needs five fields"));
        }
        let mut weekdays = field(f[4], 0, 7, &DAYS, 0)?;
        // 7 is Sunday too.
        if weekdays & (1 << 7) != 0 {
            weekdays = (weekdays | 1) & !(1 << 7);
        }
        Ok(Self {
            minutes: field(f[0], 0, 59, &[], 0)?,
            hours: field(f[1], 0, 23, &[], 0)?,
            days: field(f[2], 1, 31, &[], 0)?,
            months: field(f[3], 1, 12, &MONTHS, 1)?,
            weekdays,
            days_star: f[2].starts_with('*'),
            weekdays_star: f[4].starts_with('*'),
        })
    }

    fn day_matches(&self, d: Date) -> bool {
        let dom = self.days & (1 << d.day()) != 0;
        let dow = self.weekdays & (1 << d.weekday().to_sunday_zero_offset()) != 0;
        match (self.days_star, self.weekdays_star) {
            (false, false) => dom || dow,
            _ => dom && dow,
        }
    }

    /// The first run strictly after `after`, as a wall-clock time in `tz`.
    /// None if there is none within eight years.
    pub fn next_after(&self, after: Timestamp, tz: &TimeZone) -> Option<Timestamp> {
        let start = tz.to_datetime(after);
        // Start at the next whole minute (civil time).
        let mut dt = start
            .with()
            .second(0)
            .subsec_nanosecond(0)
            .build()
            .ok()?
            .checked_add(1.minute())
            .ok()?;
        let limit = start.date().checked_add(8.years()).ok()?;
        while dt.date() <= limit {
            if self.months & (1 << dt.month()) == 0 {
                let first = Date::new(dt.year(), dt.month(), 1).ok()?;
                dt = first
                    .checked_add(1.month())
                    .ok()?
                    .to_datetime(Time::midnight());
                continue;
            }
            if !self.day_matches(dt.date()) {
                dt = dt.date().tomorrow().ok()?.to_datetime(Time::midnight());
                continue;
            }
            if self.hours & (1 << dt.hour()) == 0 {
                dt = next_hour(dt)?;
                continue;
            }
            if self.minutes & (1 << dt.minute()) == 0 {
                dt = dt.checked_add(1.minute()).ok()?;
                continue;
            }
            // Compatible: a skipped time moves later, a doubled one takes
            // the first.
            let at = tz.to_ambiguous_timestamp(dt).compatible().ok()?;
            if at > after {
                return Some(at);
            }
            dt = dt.checked_add(1.minute()).ok()?;
        }
        None
    }
}

fn next_hour(dt: DateTime) -> Option<DateTime> {
    dt.with().minute(0).build().ok()?.checked_add(1.hour()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn next(spec: &str, after: &str, tz: &str) -> String {
        let tz = TimeZone::get(tz).unwrap();
        Cron::parse(spec)
            .unwrap()
            .next_after(ts(after), &tz)
            .unwrap()
            .to_string()
    }

    #[test]
    fn basic() {
        assert_eq!(
            next("0 3 * * *", "2026-01-01T00:00:00Z", "UTC"),
            "2026-01-01T03:00:00Z"
        );
        // Strictly after.
        assert_eq!(
            next("0 3 * * *", "2026-01-01T03:00:00Z", "UTC"),
            "2026-01-02T03:00:00Z"
        );
        assert_eq!(
            next("@daily", "2026-01-01T00:00:30Z", "UTC"),
            "2026-01-02T00:00:00Z"
        );
        assert_eq!(
            next("@hourly", "2026-01-01T00:59:59Z", "UTC"),
            "2026-01-01T01:00:00Z"
        );
        // Friday 2 January 2026, 23:50: the next weekday quarter hour is
        // Monday 00:00.
        assert_eq!(
            next("*/15 * * * mon-fri", "2026-01-02T23:50:00Z", "UTC"),
            "2026-01-05T00:00:00Z"
        );
        assert_eq!(
            next("5/20 * * * *", "2026-01-01T00:26:00Z", "UTC"),
            "2026-01-01T00:45:00Z"
        );
        // Sunday as 7.
        assert_eq!(
            next("0 0 * * 7", "2026-01-01T00:00:00Z", "UTC"),
            "2026-01-04T00:00:00Z"
        );
        // Only leap years have 29 February.
        assert_eq!(
            next("0 0 29 2 *", "2026-01-01T00:00:00Z", "UTC"),
            "2028-02-29T00:00:00Z"
        );
        assert!(
            Cron::parse("0 0 31 2 *")
                .unwrap()
                .next_after(ts("2026-01-01T00:00:00Z"), &TimeZone::UTC)
                .is_none()
        );
    }

    #[test]
    fn both_day_fields_mean_either() {
        // The 13th, or any Friday: from Thursday 1 January 2026, Friday 2nd.
        assert_eq!(
            next("0 0 13 * fri", "2026-01-01T00:00:00Z", "UTC"),
            "2026-01-02T00:00:00Z"
        );
        // With a star in one day field, both must match: here only the 13th,
        // and in February only Fridays.
        assert_eq!(
            next("0 0 13 * *", "2026-01-01T00:00:00Z", "UTC"),
            "2026-01-13T00:00:00Z"
        );
        assert_eq!(
            next("0 0 * 2 fri", "2026-01-01T00:00:00Z", "UTC"),
            "2026-02-06T00:00:00Z"
        );
    }

    #[test]
    fn local_time_and_daylight_saving() {
        // 03:00 in Brussels is 02:00 UTC in winter.
        assert_eq!(
            next("0 3 * * *", "2026-01-01T00:00:00Z", "Europe/Brussels"),
            "2026-01-01T02:00:00Z"
        );
        // 29 March 2026: 02:00 jumps to 03:00. 02:30 does not exist; it
        // runs at 03:30 local (01:30 UTC), once.
        let spring = next("30 2 * * *", "2026-03-28T12:00:00Z", "Europe/Brussels");
        assert_eq!(spring, "2026-03-29T01:30:00Z");
        assert_eq!(
            next("30 2 * * *", &spring, "Europe/Brussels"),
            "2026-03-30T00:30:00Z"
        );
        // 25 October 2026: 02:30 happens twice; only the first (00:30 UTC).
        let autumn = next("30 2 * * *", "2026-10-24T12:00:00Z", "Europe/Brussels");
        assert_eq!(autumn, "2026-10-25T00:30:00Z");
        assert_eq!(
            next("30 2 * * *", &autumn, "Europe/Brussels"),
            "2026-10-26T01:30:00Z"
        );
    }

    #[test]
    fn bad_input() {
        for bad in [
            "",
            "* * * *",
            "60 * * * *",
            "* * * * 8",
            "5-1 * * * *",
            "*/0 * * * *",
            "@sometimes",
        ] {
            assert!(Cron::parse(bad).is_err(), "{bad}");
        }
    }
}
