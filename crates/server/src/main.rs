// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The FeroVault server: proxy, admin API and scheduler, run as a service.

use std::process::ExitCode;

const NAME: &str = "ferovault-server";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("--version" | "-V"), None) => {
            println!("{NAME} {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        (None, _) => {
            eprintln!("{NAME}: not implemented yet (see docs/PLAN.md)");
            ExitCode::FAILURE
        }
        _ => {
            eprintln!("usage: {NAME} [--version]");
            ExitCode::from(2)
        }
    }
}
