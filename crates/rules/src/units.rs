// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Values written as text in rule files: sizes, rates, durations,
//! percentages and cron schedules.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// A size in bytes, written as `"50MB"`, `"1.5GB"`, `"512KiB"` or `"100"`.
/// KB, MB, GB and TB are powers of 1000; KiB, MiB, GiB and TiB are powers
/// of 1024. Units are case-insensitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Size(pub u64);

impl FromStr for Size {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let t = s.trim();
        let split = t
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(t.len());
        let (num, unit) = t.split_at(split);
        let n: f64 = num
            .parse()
            .map_err(|_| format!("{s:?} is not a size such as \"50MB\""))?;
        let mul: u64 = match unit.trim().to_ascii_lowercase().as_str() {
            "" | "b" => 1,
            "kb" => 1_000,
            "mb" => 1_000_000,
            "gb" => 1_000_000_000,
            "tb" => 1_000_000_000_000,
            "kib" => 1 << 10,
            "mib" => 1 << 20,
            "gib" => 1 << 30,
            "tib" => 1 << 40,
            u => return Err(format!("unknown size unit {u:?} in {s:?}")),
        };
        let v = n * mul as f64;
        if !v.is_finite() || v < 0.0 || v > u64::MAX as f64 {
            return Err(format!("{s:?} is out of range"));
        }
        Ok(Size(v.round() as u64))
    }
}

impl TryFrom<String> for Size {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Size> for String {
    fn from(s: Size) -> String {
        s.to_string()
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}B", self.0)
    }
}

/// A length of time, written as `"90s"`, `"30m"`, `"12h"`, `"7d"` or
/// `"2w"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Span(pub Duration);

impl FromStr for Span {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let t = s.trim();
        let (num, unit) = t.split_at(t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()));
        let n: u64 = num
            .parse()
            .map_err(|_| format!("{s:?} is not a time span such as \"7d\""))?;
        let secs = match unit.trim() {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            "w" => 7 * 86_400,
            u => {
                return Err(format!(
                    "unknown time unit {u:?} in {s:?} (use s, m, h, d or w)"
                ));
            }
        };
        if n == 0 {
            return Err(format!("{s:?} must be longer than zero"));
        }
        n.checked_mul(secs)
            .map(|v| Span(Duration::from_secs(v)))
            .ok_or_else(|| format!("{s:?} is out of range"))
    }
}

impl TryFrom<String> for Span {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Span> for String {
    fn from(s: Span) -> String {
        format!("{}s", s.0.as_secs())
    }
}

/// A rate, written as `"1/s"`, `"30/m"`, `"100/h"` or `"1/5s"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Rate {
    /// Requests.
    pub count: u32,
    /// Per this much time.
    pub per: Duration,
}

impl FromStr for Rate {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (n, per) = s
            .trim()
            .split_once('/')
            .ok_or_else(|| format!("{s:?} is not a rate such as \"1/s\""))?;
        let count: u32 = n
            .trim()
            .parse()
            .ok()
            .filter(|c| *c > 0)
            .ok_or_else(|| format!("{s:?}: the count must be a whole number above zero"))?;
        let per = per.trim();
        let span = if per.starts_with(|c: char| c.is_ascii_digit()) {
            per.parse::<Span>()?
        } else {
            format!("1{per}").parse::<Span>()?
        };
        Ok(Rate { count, per: span.0 })
    }
}

impl TryFrom<String> for Rate {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Rate> for String {
    fn from(r: Rate) -> String {
        format!("{}/{}s", r.count, r.per.as_secs())
    }
}

/// A percentage from 0 to 100, written as `"5%"`.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Percent(pub f64);

impl FromStr for Percent {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let v: f64 = s
            .trim()
            .strip_suffix('%')
            .and_then(|n| n.trim().parse().ok())
            .ok_or_else(|| format!("{s:?} is not a percentage such as \"5%\""))?;
        if !(0.0..=100.0).contains(&v) {
            return Err(format!("{s:?} must be between 0% and 100%"));
        }
        Ok(Percent(v))
    }
}

impl TryFrom<String> for Percent {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Percent> for String {
    fn from(p: Percent) -> String {
        format!("{}%", p.0)
    }
}

/// When a rule runs: a cron schedule (five fields: minute, hour, day of
/// month, month, day of week), `@hourly`, `@daily`, `@weekly`, `@monthly`,
/// `@yearly`, or `adaptive` (between `interval_min` and `interval_max`).
/// Run by the scheduler in the crawler crate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Schedule(pub String);

impl FromStr for Schedule {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let t = s.trim();
        if t == "adaptive" {
            return Ok(Schedule(t.into()));
        }
        if t.starts_with('@') {
            return match t {
                "@hourly" | "@daily" | "@weekly" | "@monthly" | "@yearly" | "@annually" => {
                    Ok(Schedule(t.into()))
                }
                _ => Err(format!("unknown schedule {t:?}")),
            };
        }
        let fields: Vec<&str> = t.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "{s:?} needs five fields: minute hour day-of-month month day-of-week"
            ));
        }
        const MONTHS: [&str; 12] = [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ];
        const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
        let limits: [(&str, u32, u32, &[&str], u32); 5] = [
            ("minute", 0, 59, &[], 0),
            ("hour", 0, 23, &[], 0),
            ("day of month", 1, 31, &[], 0),
            ("month", 1, 12, &MONTHS, 1),
            ("day of week", 0, 7, &DAYS, 0),
        ];
        for (f, (what, lo, hi, names, first)) in fields.iter().zip(limits) {
            check_cron_field(f, lo, hi, names, first)
                .map_err(|e| format!("{s:?}: {what} field {f:?}: {e}"))?;
        }
        Ok(Schedule(fields.join(" ")))
    }
}

fn check_cron_field(f: &str, lo: u32, hi: u32, names: &[&str], first: u32) -> Result<(), String> {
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
    for part in f.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (part, None),
        };
        if let Some(s) = step {
            let n: u32 = s
                .parse()
                .map_err(|_| format!("step {s:?} is not a number"))?;
            if n == 0 {
                return Err("a step must be above zero".into());
            }
        }
        if range == "*" {
            continue;
        }
        match range.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (value(a)?, value(b)?);
                if a > b {
                    return Err(format!("range {a}-{b} runs backwards"));
                }
            }
            None => {
                value(range)?;
            }
        }
    }
    Ok(())
}

impl Schedule {
    /// Whether this is the adaptive schedule.
    pub fn is_adaptive(&self) -> bool {
        self.0 == "adaptive"
    }
}

impl TryFrom<String> for Schedule {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Schedule> for String {
    fn from(s: Schedule) -> String {
        s.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!("50MB".parse::<Size>().unwrap().0, 50_000_000);
        assert_eq!("1.5GB".parse::<Size>().unwrap().0, 1_500_000_000);
        assert_eq!("512KiB".parse::<Size>().unwrap().0, 512 * 1024);
        assert_eq!("100".parse::<Size>().unwrap().0, 100);
        assert_eq!(" 2 gib ".parse::<Size>().unwrap().0, 2 << 30);
        assert!("50XB".parse::<Size>().is_err());
        assert!("MB".parse::<Size>().is_err());
        assert!("-1MB".parse::<Size>().is_err());
    }

    #[test]
    fn spans_rates_percents() {
        assert_eq!("7d".parse::<Span>().unwrap().0.as_secs(), 7 * 86_400);
        assert!("0d".parse::<Span>().is_err());
        assert!("7y".parse::<Span>().is_err());
        let r: Rate = "1/s".parse().unwrap();
        assert_eq!((r.count, r.per.as_secs()), (1, 1));
        let r: Rate = "30/5m".parse().unwrap();
        assert_eq!((r.count, r.per.as_secs()), (30, 300));
        assert!("0/s".parse::<Rate>().is_err());
        assert!("fast".parse::<Rate>().is_err());
        assert_eq!("5%".parse::<Percent>().unwrap().0, 5.0);
        assert!("120%".parse::<Percent>().is_err());
        assert!("5".parse::<Percent>().is_err());
    }

    #[test]
    fn schedules() {
        for ok in [
            "0 3 * * *",
            "*/15 * * * mon-fri",
            "0 0 1 jan,jul *",
            "@daily",
            "5 4 * * 7",
            "adaptive",
        ] {
            assert!(ok.parse::<Schedule>().is_ok(), "{ok}");
        }
        for bad in [
            "0 3 * *",
            "60 * * * *",
            "0 24 * * *",
            "0 0 0 * *",
            "* * * 13 *",
            "*/0 * * * *",
            "5-1 * * * *",
            "@sometimes",
        ] {
            assert!(bad.parse::<Schedule>().is_err(), "{bad}");
        }
    }
}
