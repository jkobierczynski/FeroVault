// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! systemd (Linux).
//!
//! The system service runs with a dynamic user (`DynamicUser=yes`): an
//! unprivileged account made for the service, with no rights elsewhere.
//! Its data folder and the CA secret's folder are state directories that
//! systemd creates and owns for that user (mode 0700), so both must be
//! folders directly under `/var/lib`. The rest of the file system is read
//! only, and home folders and `/tmp` are hidden from it, so the program,
//! the config and the rules must not be under `/home`, `/root` or `/tmp`.
//! The user service runs as the user, without these limits.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Install, NAME, sh};
use crate::config::{Config, Scope};
use crate::{Error, Result};

/// Where the unit file goes.
pub fn unit_path(scope: Scope) -> Result<PathBuf> {
    Ok(match scope {
        Scope::System => PathBuf::from(format!("/etc/systemd/system/{NAME}.service")),
        Scope::User => {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .ok_or_else(|| Error::Service("the home folder is unknown".into()))?;
            base.join(format!("systemd/user/{NAME}.service"))
        }
    })
}

/// The state directory names for the system service (`StateDirectory=`).
pub fn state_dirs(config: &Config) -> Result<Vec<String>> {
    let secret_dir = config
        .ca_secret
        .parent()
        .ok_or_else(|| Error::Service("ca_secret has no folder".into()))?;
    let mut names = Vec::new();
    for (what, d) in [
        ("data_dir", config.data_dir.as_path()),
        ("the ca_secret folder", secret_dir),
    ] {
        match d.strip_prefix("/var/lib") {
            Ok(rest) if rest.components().count() == 1 => {
                names.push(rest.to_string_lossy().into_owned());
            }
            _ => {
                return Err(Error::Service(format!(
                    "{what} {} must be a folder directly under /var/lib for the \
                     system service (systemd makes it for the service's own user)",
                    d.display()
                )));
            }
        }
    }
    Ok(names)
}

/// The paths the system service cannot see.
fn hidden(p: &Path) -> bool {
    ["/home", "/root", "/tmp", "/run/user"]
        .iter()
        .any(|h| p.starts_with(h))
}

/// The unit file.
pub fn unit(i: &Install, config: &Config) -> Result<String> {
    let mut u = String::from("[Unit]\nDescription=FeroVault server\n");
    if i.scope == Scope::System {
        u += "Wants=network-online.target\nAfter=network-online.target\n";
    }
    u += &format!(
        "\n[Service]\nType=exec\nExecStart={} run --config {}\n\
         Restart=on-failure\nRestartSec=5\nTimeoutStopSec=30\n",
        quote(&i.exe),
        quote(&i.config)
    );
    if i.scope == Scope::System {
        let mut paths: Vec<(&str, &Path)> =
            vec![("the program", &i.exe), ("the config", &i.config)];
        if let Some(r) = &config.rules {
            paths.push(("the rules file", r));
        }
        if let Some(l) = &config.log_file {
            paths.push(("the log file", l));
        }
        for (what, p) in paths {
            if hidden(p) {
                return Err(Error::Service(format!(
                    "{what} {} is under a folder the system service cannot see; \
                     put it elsewhere (for example /usr/local/bin or /etc/ferovault)",
                    p.display()
                )));
            }
        }
        let dirs = state_dirs(config)?;
        u += &format!(
            "DynamicUser=yes\nStateDirectory={}\nStateDirectoryMode=0700\n\
             NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n\
             PrivateDevices=yes\nProtectKernelTunables=yes\nProtectControlGroups=yes\n\
             RestrictSUIDSGID=yes\nLockPersonality=yes\n",
            dirs.join(" ")
        );
        if let Some(d) = config.log_file.as_deref().and_then(Path::parent) {
            u += &format!("ReadWritePaths={}\n", quote(d));
        }
    }
    u += &format!(
        "\n[Install]\nWantedBy={}\n",
        match i.scope {
            Scope::System => "multi-user.target",
            Scope::User => "default.target",
        }
    );
    Ok(u)
}

/// A path as one quoted systemd argument.
fn quote(p: &Path) -> String {
    let s = p.to_string_lossy();
    let mut q = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => q += "\\\\",
            '"' => q += "\\\"",
            '%' => q += "%%",
            '$' => q += "$$",
            c => q.push(c),
        }
    }
    q.push('"');
    q
}

fn systemctl(scope: Scope) -> Command {
    let mut c = Command::new("systemctl");
    if scope == Scope::User {
        c.arg("--user");
    }
    c
}

/// Write the unit, enable and start it.
pub fn install(i: &Install, config: &Config) -> Result<()> {
    let text = unit(i, config)?;
    if i.scope == Scope::User {
        // The system service's folders are made by systemd for its user.
        crate::app::private_dir(&config.data_dir)?;
    }
    let path = unit_path(i.scope)?;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| Error::Io(d.to_path_buf(), e))?;
    }
    std::fs::write(&path, text).map_err(|e| Error::Io(path.clone(), e))?;
    sh(systemctl(i.scope).arg("daemon-reload"))?;
    sh(systemctl(i.scope).args(["enable", "--now", &format!("{NAME}.service")]))?;
    Ok(())
}

/// Stop, disable and remove the unit.
pub fn uninstall(scope: Scope) -> Result<()> {
    let path = unit_path(scope)?;
    if !path.exists() {
        return Err(Error::Service(format!(
            "not installed ({} is missing)",
            path.display()
        )));
    }
    sh(systemctl(scope).args(["disable", "--now", &format!("{NAME}.service")]))?;
    std::fs::remove_file(&path).map_err(|e| Error::Io(path.clone(), e))?;
    sh(systemctl(scope).arg("daemon-reload"))?;
    Ok(())
}

/// `systemctl start` or `stop`.
pub fn control(scope: Scope, verb: &str) -> Result<()> {
    sh(systemctl(scope).args([verb, &format!("{NAME}.service")])).map(drop)
}

/// `running`, `stopped` or `not installed`.
pub fn status(scope: Scope) -> Result<&'static str> {
    if !unit_path(scope)?.exists() {
        return Ok("not installed");
    }
    let out = systemctl(scope)
        .args(["is-active", &format!("{NAME}.service")])
        .output()
        .map_err(|e| Error::Service(e.to_string()))?;
    Ok(match String::from_utf8_lossy(&out.stdout).trim() {
        "active" | "reloading" | "deactivating" => "running",
        "activating" => "starting",
        _ => "stopped",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Places;

    fn sys() -> (Install, Config) {
        let c = Places {
            config: "/etc/ferovault/ferovault.toml".into(),
            data_dir: "/var/lib/ferovault".into(),
            ca_secret: "/var/lib/ferovault-secret/ca.secret".into(),
            rules: "/etc/ferovault/rules.toml".into(),
        }
        .config();
        let i = Install {
            scope: Scope::System,
            config: "/etc/ferovault/ferovault.toml".into(),
            exe: "/usr/local/bin/ferovault-server".into(),
        };
        (i, c)
    }

    #[test]
    fn system_unit() {
        let (i, c) = sys();
        let u = unit(&i, &c).unwrap();
        assert!(u.contains(
            "ExecStart=\"/usr/local/bin/ferovault-server\" run --config \"/etc/ferovault/ferovault.toml\"\n"
        ));
        assert!(u.contains("DynamicUser=yes\nStateDirectory=ferovault ferovault-secret\n"));
        assert!(u.contains("WantedBy=multi-user.target"));
        let mut home = i.clone();
        home.exe = "/home/me/ferovault-server".into();
        assert!(
            unit(&home, &c)
                .unwrap_err()
                .to_string()
                .contains("cannot see")
        );
        let mut c2 = c.clone();
        c2.data_dir = "/srv/ferovault".into();
        assert!(
            unit(&i, &c2)
                .unwrap_err()
                .to_string()
                .contains("directly under /var/lib")
        );
        c2.data_dir = "/var/lib/a/b".into();
        assert!(unit(&i, &c2).is_err());
    }

    #[test]
    fn user_unit_and_quoting() {
        let (mut i, c) = sys();
        i.scope = Scope::User;
        i.exe = "/home/me/bin/fero vault$%\"x".into();
        let u = unit(&i, &c).unwrap();
        assert!(u.contains("ExecStart=\"/home/me/bin/fero vault$$%%\\\"x\" run"));
        assert!(!u.contains("DynamicUser"));
        assert!(u.contains("WantedBy=default.target"));
    }
}
