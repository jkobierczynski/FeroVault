// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! launchd (macOS).
//!
//! The system service is a launch daemon (`/Library/LaunchDaemons`) and
//! runs as root; the user service is a launch agent of the logged-in
//! user. launchd starts it at boot (or login) and again if it fails, not
//! after a clean stop. Its output goes to `<data_dir>/server.log`.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Install, LABEL, sh};
use crate::config::{Config, Scope};
use crate::{Error, Result};

/// Where the property list goes.
pub fn plist_path(scope: Scope) -> Result<PathBuf> {
    Ok(match scope {
        Scope::System => PathBuf::from(format!("/Library/LaunchDaemons/{LABEL}.plist")),
        Scope::User => std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| Error::Service("the home folder is unknown".into()))?
            .join(format!("Library/LaunchAgents/{LABEL}.plist")),
    })
}

fn esc(p: &Path) -> String {
    p.to_string_lossy()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The property list.
pub fn plist(i: &Install, config: &Config) -> String {
    let log = config
        .log_file
        .clone()
        .unwrap_or_else(|| config.data_dir.join("server.log"));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>run</string>
    <string>--config</string>
    <string>{}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ExitTimeOut</key><integer>30</integer>
  <key>StandardOutPath</key><string>{}</string>
  <key>StandardErrorPath</key><string>{}</string>
</dict>
</plist>
"#,
        esc(&i.exe),
        esc(&i.config),
        esc(&log),
        esc(&log)
    )
}

fn domain(scope: Scope) -> Result<String> {
    match scope {
        Scope::System => Ok("system".into()),
        Scope::User => Ok(format!("gui/{}", sh(Command::new("id").arg("-u"))?.trim())),
    }
}

fn target(scope: Scope) -> Result<String> {
    Ok(format!("{}/{LABEL}", domain(scope)?))
}

/// Write the property list and load it (which starts the server).
pub fn install(i: &Install, config: &Config) -> Result<()> {
    crate::app::private_dir(&config.data_dir)?;
    let path = plist_path(i.scope)?;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| Error::Io(d.to_path_buf(), e))?;
    }
    // A service loaded from an earlier install is replaced.
    let _ = Command::new("launchctl")
        .args(["bootout", &target(i.scope)?])
        .output();
    std::fs::write(&path, plist(i, config)).map_err(|e| Error::Io(path.clone(), e))?;
    sh(Command::new("launchctl")
        .args(["bootstrap", &domain(i.scope)?])
        .arg(&path))?;
    Ok(())
}

/// Unload the service and remove its property list.
pub fn uninstall(scope: Scope) -> Result<()> {
    let path = plist_path(scope)?;
    if !path.exists() {
        return Err(Error::Service(format!(
            "not installed ({} is missing)",
            path.display()
        )));
    }
    let _ = Command::new("launchctl")
        .args(["bootout", &target(scope)?])
        .output();
    std::fs::remove_file(&path).map_err(|e| Error::Io(path.clone(), e))
}

/// Start the service; load it first if a stop unloaded it.
pub fn start(scope: Scope) -> Result<()> {
    if Command::new("launchctl")
        .args(["print", &target(scope)?])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        sh(Command::new("launchctl").args(["kickstart", &target(scope)?])).map(drop)
    } else {
        let path = plist_path(scope)?;
        sh(Command::new("launchctl")
            .args(["bootstrap", &domain(scope)?])
            .arg(&path))
        .map(drop)
    }
}

/// Stop the service. It is unloaded, so launchd does not start it again
/// until the next boot or `start`.
pub fn stop(scope: Scope) -> Result<()> {
    sh(Command::new("launchctl").args(["bootout", &target(scope)?])).map(drop)
}

/// `running`, `stopped` or `not installed`.
pub fn status(scope: Scope) -> Result<&'static str> {
    if !plist_path(scope)?.exists() {
        return Ok("not installed");
    }
    let out = Command::new("launchctl")
        .args(["print", &target(scope)?])
        .output()
        .map_err(|e| Error::Service(e.to_string()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(
        if out.status.success() && text.contains("state = running") {
            "running"
        } else {
            "stopped"
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Places;

    #[test]
    fn property_list() {
        let c = Places {
            config: "/Library/Application Support/FeroVault/ferovault.toml".into(),
            data_dir: "/Library/Application Support/FeroVault/data".into(),
            ca_secret: "/Library/Application Support/FeroVault/secret/ca.secret".into(),
            rules: "/x".into(),
        }
        .config();
        let i = Install {
            scope: Scope::System,
            config: "/Library/Application Support/FeroVault/a&b.toml".into(),
            exe: "/usr/local/bin/ferovault-server".into(),
        };
        let p = plist(&i, &c);
        assert!(p.contains(
            "<string>/usr/local/bin/ferovault-server</string>\n    <string>run</string>"
        ));
        assert!(p.contains("<string>/Library/Application Support/FeroVault/a&amp;b.toml</string>"));
        // data_dir joined with server.log (a backslash on Windows).
        assert!(p.contains("FeroVault/data") && p.contains("server.log</string>"));
        assert!(p.contains("<key>SuccessfulExit</key><false/>"));
    }
}
