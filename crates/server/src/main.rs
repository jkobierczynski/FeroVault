// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The FeroVault server: proxy, admin API and scheduler, run as a service.
//!
//! ```text
//! ferovault-server --version
//! ferovault-server run [--config FILE]
//! ferovault-server config check FILE
//! ferovault-server config default [--user]
//! ferovault-server service install [--user] [--config FILE]
//! ferovault-server service uninstall|start|stop|status [--user]
//! ```
//!
//! Without `--config`, `run` and `service install` use the default config
//! file of the scope: the system one, or the user's with `--user`.

use std::path::PathBuf;
use std::process::ExitCode;

use ferovault_server::{Config, Scope, service};

const NAME: &str = "ferovault-server";

const USAGE: &str = "usage:
  ferovault-server --version
  ferovault-server run [--user] [--config FILE]
  ferovault-server config check FILE
  ferovault-server config default [--user]
  ferovault-server service install [--user] [--config FILE]
  ferovault-server service uninstall|start|stop|status [--user]";

/// `--user` and `--config FILE`, in any order.
struct Flags {
    scope: Scope,
    config: Option<PathBuf>,
}

fn flags(rest: &[&str], allow_config: bool) -> Option<Flags> {
    let mut f = Flags {
        scope: Scope::System,
        config: None,
    };
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match *a {
            "--user" => f.scope = Scope::User,
            "--config" if allow_config => f.config = Some(PathBuf::from(it.next()?)),
            _ => return None,
        }
    }
    Some(f)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match a.as_slice() {
        ["--version" | "-V"] => {
            println!("{NAME} {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["run", rest @ ..] => match flags(rest, true) {
            Some(f) => run(f),
            None => return usage(),
        },
        ["service-run", "--config", file] => service_run(PathBuf::from(file)),
        ["config", "check", file] => Config::load(file.as_ref()).map(|c| {
            println!(
                "{}: ok (API {}, proxy {})",
                file, c.api.listen, c.proxy.listen
            );
        }),
        ["config", "default", rest @ ..] => match flags(rest, false) {
            Some(f) => service::places(f.scope)
                .map(|p| print!("{}", p.config().to_toml()))
                .map_err(|e| e.to_string()),
            None => return usage(),
        },
        ["service", verb, rest @ ..] => {
            let Some(f) = flags(rest, *verb == "install") else {
                return usage();
            };
            service_cmd(verb, f)
        }
        _ => return usage(),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{NAME}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn run(f: Flags) -> Result<(), String> {
    let path = match f.config {
        Some(p) => p,
        None => service::places(f.scope).map_err(|e| e.to_string())?.config,
    };
    let config = Config::load(&path)?;
    ferovault_server::init_log(config.log_file.as_deref()).map_err(|e| e.to_string())?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(async {
            let stop = ferovault_server::signal();
            ferovault_server::run(config, stop).await
        })
        .map_err(|e| e.to_string())
}

#[cfg(windows)]
fn service_run(config: PathBuf) -> Result<(), String> {
    service::windows::dispatch(config).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn service_run(_config: PathBuf) -> Result<(), String> {
    Err("service-run is for the Windows service manager; use run".into())
}

fn service_cmd(verb: &str, f: Flags) -> Result<(), String> {
    let s = f.scope;
    let r = match verb {
        "install" => service::Install::new(s, f.config).and_then(|i| {
            let c = service::install(&i)?;
            println!(
                "installed and started; admin API on {}, proxy on {}; config {}",
                c.api.listen,
                c.proxy.listen,
                i.config.display()
            );
            Ok(())
        }),
        "uninstall" => service::uninstall(s).map(|()| println!("removed (config and data stay)")),
        "start" => service::start(s),
        "stop" => service::stop(s),
        "status" => service::status(s).map(|st| println!("{st}")),
        _ => return Err(format!("unknown service command {verb:?}\n{USAGE}")),
    };
    r.map_err(|e| e.to_string())
}
