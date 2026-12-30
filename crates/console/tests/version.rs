// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The binary starts and reports its version.

use std::process::Command;

#[test]
fn prints_version() {
    let out = Command::new(env!("CARGO_BIN_EXE_ferovault-console"))
        .arg("--version")
        .output()
        .expect("run binary");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).expect("utf-8");
    assert_eq!(
        stdout.trim(),
        concat!("ferovault-console ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn rejects_unknown_argument() {
    let out = Command::new(env!("CARGO_BIN_EXE_ferovault-console"))
        .arg("--no-such-flag")
        .output()
        .expect("run binary");
    assert_eq!(out.status.code(), Some(2));
}
