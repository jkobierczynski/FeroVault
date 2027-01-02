// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The commands that go through the admin API (step 1j), and how the tool
//! finds the server: a paired profile (the remote door) by default, or
//! `--local` (the local door, with the admin token from the server's data
//! folder, which needs read access to it).

use std::path::PathBuf;

use ferovault_api as api;
use ferovault_client::{Client, Profile, Target};
use ferovault_server::config::{Config, Places, Scope};

/// Options every API command takes.
#[derive(Default)]
pub struct Global {
    /// Print the API's JSON answer.
    pub json: bool,
    /// Use the local door.
    pub local: bool,
    /// The server config, for `--local` and `local` commands.
    pub config: Option<PathBuf>,
    /// The profile folder.
    pub profile: Option<PathBuf>,
}

impl Global {
    /// Take the global options out of `args`, wherever they are.
    pub fn take(args: &mut Vec<String>) -> Result<Self, String> {
        let mut g = Self::default();
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--json" => {
                    g.json = true;
                    args.remove(i);
                }
                "--local" => {
                    g.local = true;
                    args.remove(i);
                }
                "--config" | "--profile" => {
                    let flag = args.remove(i);
                    if i >= args.len() {
                        return Err(format!("{flag} needs a value"));
                    }
                    let v = PathBuf::from(args.remove(i));
                    if flag == "--config" {
                        g.config = Some(v);
                    } else {
                        g.profile = Some(v);
                    }
                }
                _ => i += 1,
            }
        }
        Ok(g)
    }

    /// The server config: `--config`, or the user's, or the system's.
    pub fn server_config(&self) -> Result<Config, String> {
        if let Some(p) = &self.config {
            return Config::load(p);
        }
        for scope in [Scope::User, Scope::System] {
            if let Some(p) = Places::default_for(scope)
                && p.config.exists()
            {
                return Config::load(&p.config);
            }
        }
        Err("no server config found; name one with --config FILE".into())
    }

    /// The profile folder: `--profile`, or the default.
    pub fn profile_dir(&self) -> Result<PathBuf, String> {
        self.profile
            .clone()
            .or_else(Profile::default_dir)
            .ok_or_else(|| "no profile folder known; name one with --profile DIR".into())
    }

    /// A client for the door these options name.
    pub fn client(&self) -> Result<Client, String> {
        if self.local {
            let c = self.server_config()?;
            let t = Target::local(c.api.listen, &c.data_dir).map_err(|e| e.to_string())?;
            return Ok(Client::new(t));
        }
        let dir = self.profile_dir()?;
        if !dir.join("profile.json").exists() {
            return Err(format!(
                "this device is not paired ({} holds no profile): run \
                 `ferovault pair SERVER CODE`, or use --local on the server",
                dir.display()
            ));
        }
        let p = Profile::load(&dir).map_err(|e| e.to_string())?;
        Ok(Client::new(Target::Remote(Box::new(p))))
    }
}

/// RFC 3339 in UTC, from ms since 1970.
pub fn when(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| ms.to_string())
}

fn parse_time(s: &str) -> Result<i64, String> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .map(|t| (t.unix_timestamp_nanos() / 1_000_000) as i64)
        .map_err(|e| format!("{s:?}: {e} (for example 2026-01-01T00:00:00Z)"))
}

fn mode_name(m: &api::Mode) -> String {
    match m {
        api::Mode::Live => "live".into(),
        api::Mode::LiveWithFallback => "live-with-fallback".into(),
        api::Mode::ArchiveFirst => "archive-first".into(),
        api::Mode::Offline => "offline".into(),
        api::Mode::TimeTravel { as_of } => format!("time-travel {}", when(*as_of)),
    }
}

fn role(s: &str) -> Result<api::Role, String> {
    match s {
        "viewer" => Ok(api::Role::Viewer),
        "archiver" => Ok(api::Role::Archiver),
        "admin" => Ok(api::Role::Admin),
        _ => Err(format!("{s:?}: a role is viewer, archiver or admin")),
    }
}

fn id(s: &str) -> Result<i64, String> {
    s.parse().map_err(|_| format!("{s:?}: not a capture id"))
}

fn json(v: &impl serde::Serialize) {
    println!("{}", serde_json::to_string_pretty(v).expect("serialises"));
}

fn capture_line(c: &api::Capture) -> String {
    let mut s = format!("{}\t{}\t{}", c.id, when(c.captured_at), c.page_url);
    if c.pinned {
        s += "\t[pinned]";
    }
    if let Some(t) = c.trashed_at {
        s += &format!("\t[trash since {}]", when(t));
    }
    s
}

fn proxy_line(p: &api::ProxyStatus) -> String {
    format!(
        "proxy: {} on {}, mode {}, {} captures written{}",
        if p.running { "running" } else { "stopped" },
        p.listen,
        mode_name(&p.mode),
        p.captures_written,
        if p.not_recorded_reserve > 0 {
            format!(
                ", {} not recorded (free-space reserve)",
                p.not_recorded_reserve
            )
        } else {
            String::new()
        }
    )
}

fn device_line(d: &api::Device) -> String {
    let mut s = format!(
        "{}\t{}\t{}\t{}\tpaired {}",
        d.id,
        format!("{:?}", d.role).to_lowercase(),
        format!("{:?}", d.kind).to_lowercase(),
        d.name,
        when(d.paired_at)
    );
    if let Some(o) = &d.origin {
        s += &format!("\t{o}");
    }
    if let Some(t) = d.revoked_at {
        s += &format!("\tREVOKED {}", when(t));
    }
    s
}

/// `list` options.
#[derive(Default)]
struct ListOpts {
    prefix: Option<String>,
    limit: Option<usize>,
    before: Option<i64>,
    all: bool,
}

fn list_opts(rest: &[&str]) -> Result<ListOpts, String> {
    let mut o = ListOpts::default();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .map(|s| s.to_string())
                .ok_or_else(|| format!("{a} needs a value"))
        };
        match *a {
            "--prefix" => o.prefix = Some(val()?),
            "--limit" => {
                let v = val()?;
                o.limit = Some(v.parse().map_err(|_| format!("{v:?}: not a number"))?);
            }
            "--before" => o.before = Some(id(&val()?)?),
            "--all" => o.all = true,
            _ => return Err(format!("{a:?}: unknown option")),
        }
    }
    Ok(o)
}

/// Run an API command; None if `a` is not one.
pub fn run(g: &Global, a: &[&str]) -> Option<Result<(), String>> {
    let r = match a {
        ["status"] => status(g),
        ["proxy", "start"] => with(g, |c| c.proxy_start(), |p| println!("{}", proxy_line(p))),
        ["proxy", "stop"] => with(g, |c| c.proxy_stop(), |p| println!("{}", proxy_line(p))),
        ["mode"] => with(g, |c| c.mode(), |m| println!("{}", mode_name(m))),
        ["mode", "time-travel", t] => parse_time(t).and_then(|as_of| {
            with(
                g,
                |c| c.set_mode(api::Mode::TimeTravel { as_of }),
                |m| println!("mode: {}", mode_name(m)),
            )
        }),
        ["mode", m] => {
            let mode = match *m {
                "live" => api::Mode::Live,
                "live-with-fallback" => api::Mode::LiveWithFallback,
                "archive-first" => api::Mode::ArchiveFirst,
                "offline" => api::Mode::Offline,
                _ => {
                    return Some(Err(format!(
                        "{m:?}: a mode is live, live-with-fallback, archive-first, offline \
                         or time-travel TIME"
                    )));
                }
            };
            with(
                g,
                |c| c.set_mode(mode),
                |m| println!("mode: {}", mode_name(m)),
            )
        }
        ["list", rest @ ..] => list(g, rest),
        ["show", i] => {
            id(i).and_then(|i| with(g, |c| c.capture(i), |c| println!("{}", capture_line(c))))
        }
        ["delete", i] => id(i).and_then(|i| {
            with(
                g,
                |c| c.trash(i),
                |c| println!("moved to the trash: {}", capture_line(c)),
            )
        }),
        ["restore", i] => id(i).and_then(|i| {
            with(
                g,
                |c| c.restore(i),
                |c| println!("restored: {}", capture_line(c)),
            )
        }),
        ["mark", url, rest @ ..] => {
            let private_network = match rest {
                [] => false,
                ["--private-network"] => true,
                _ => return Some(Err(format!("{rest:?}: unknown option"))),
            };
            let req = api::MarkRequest {
                url: url.to_string(),
                private_network,
            };
            with(g, |c| c.mark(&req), mark_out)
        }
        ["pair", server, code] => pair(g, server, code),
        ["devices"] => with(
            g,
            |c| c.devices(),
            |d| {
                for x in d {
                    println!("{}", device_line(x));
                }
            },
        ),
        ["devices", "code", name, r] => role(r).and_then(|r| {
            with(
                g,
                |c| c.pairing_code(name, r),
                |p| {
                    println!("pairing code: {}", p.code);
                    println!("works until {} and once", when(p.expires_at));
                    if let Some(s) = &p.remote {
                        println!("on the new device: ferovault pair {s} {}", p.code);
                    }
                },
            )
        }),
        ["devices", "cancel"] => with(
            g,
            |c| c.cancel_pairing(),
            |had| {
                println!(
                    "{}",
                    if *had {
                        "the pairing code was cancelled"
                    } else {
                        "no pairing code was waiting"
                    }
                )
            },
        ),
        ["devices", "revoke", dev] => with(
            g,
            |c| c.revoke(dev),
            |d| println!("revoked: {}", device_line(d)),
        ),
        ["audit", rest @ ..] => audit(g, rest),
        _ => return None,
    };
    Some(r)
}

/// Call the API; print JSON with `--json`, else with `human`.
fn with<T: serde::Serialize>(
    g: &Global,
    call: impl FnOnce(&Client) -> ferovault_client::Result<T>,
    human: impl FnOnce(&T),
) -> Result<(), String> {
    let c = g.client()?;
    let v = call(&c).map_err(|e| e.to_string())?;
    if g.json {
        json(&v);
    } else {
        human(&v);
    }
    Ok(())
}

fn status(g: &Global) -> Result<(), String> {
    with(
        g,
        |c| c.status(),
        |s| {
            println!("server {} (up {} s)", s.version, s.uptime_s);
            println!("{}", proxy_line(&s.proxy));
            let st = &s.store;
            println!(
                "store: {} captures ({} in the trash), {} bytes stored",
                st.captures, st.trashed, st.stored_bytes
            );
            println!(
                "free space: {} bytes, reserve {} bytes, recording {}",
                st.free_bytes,
                st.reserve_bytes,
                if st.recording { "on" } else { "STOPPED" }
            );
        },
    )
}

fn list(g: &Global, rest: &[&str]) -> Result<(), String> {
    let ListOpts {
        prefix,
        limit,
        mut before,
        all,
    } = list_opts(rest)?;
    let c = g.client()?;
    let mut out = Vec::new();
    loop {
        let p = c
            .captures(before, prefix.as_deref(), limit)
            .map_err(|e| e.to_string())?;
        let next = p.next;
        out.extend(p.captures);
        match next {
            Some(n) if all => before = Some(n),
            _ => {
                if g.json {
                    json(&api::CapturePage {
                        captures: out,
                        next: if all { None } else { next },
                    });
                } else {
                    for c in &out {
                        println!("{}", capture_line(c));
                    }
                    if let (Some(n), false) = (next, all) {
                        println!("more: --before {n}, or --all");
                    }
                }
                return Ok(());
            }
        }
    }
}

fn mark_out(r: &api::MarkResult) {
    match &r.capture {
        Some(c) => println!("recorded: {}", capture_line(c)),
        None => println!(
            "fetched but not recorded (never-intercept, never-archive, a tracker, or the free-space reserve)"
        ),
    }
    println!("page status {}, {} file(s)", r.status, r.files);
    for f in &r.failed {
        println!("  failed: {} ({})", f.url, f.error);
    }
    for p in &r.private {
        println!("  private address, not fetched: {p}");
    }
    if r.skipped > 0 {
        println!("  {} file(s) past the limit, not fetched", r.skipped);
    }
}

fn pair(g: &Global, server: &str, code: &str) -> Result<(), String> {
    let dir = g.profile_dir()?;
    if dir.join("profile.json").exists() {
        return Err(format!(
            "{} already holds a profile; remove it, or name another with --profile DIR",
            dir.display()
        ));
    }
    let p = ferovault_client::pair(server, code).map_err(|e| e.to_string())?;
    p.save(&dir).map_err(|e| e.to_string())?;
    if g.json {
        json(&p.device);
    } else {
        println!(
            "paired with {server} as {} ({}, role {})",
            p.device.name,
            p.device.id,
            format!("{:?}", p.device.role).to_lowercase()
        );
        println!("profile: {}", dir.display());
    }
    Ok(())
}

fn audit(g: &Global, rest: &[&str]) -> Result<(), String> {
    let (mut before, mut limit) = (None, None);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
        let n = |v: &str| v.parse::<u64>().map_err(|_| format!("{v:?}: not a number"));
        match *a {
            "--before" => before = Some(n(v)?),
            "--limit" => limit = Some(n(v)? as usize),
            _ => return Err(format!("{a:?}: unknown option")),
        }
    }
    with(
        g,
        |c| c.audit(before, limit),
        |p| {
            for e in &p.entries {
                println!("{}", audit_line(e));
            }
            if let Some(n) = p.next {
                println!("more: --before {n}");
            }
        },
    )
}

/// One audit entry for people.
pub fn audit_line(e: &api::AuditEntry) -> String {
    let who = if e.device.is_empty() {
        "-".to_string()
    } else {
        format!("{} ({})", e.device, e.name)
    };
    let mut s = format!(
        "{}\t{}\t{}\t{}\t{}",
        e.seq,
        when(e.at),
        who,
        e.status,
        e.action
    );
    if let Some(d) = &e.detail {
        s += &format!("\t{d}");
    }
    s
}

/// Used by `local` commands to print devices.
pub fn print_device(d: &api::Device) {
    println!("{}", device_line(d));
}
