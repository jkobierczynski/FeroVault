// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Firefox profiles, and whether each one trusts the CA.
//!
//! Firefox has its own certificate store in every profile. On Windows and
//! macOS it also trusts roots added to the system store, unless
//! `security.enterprise_roots.enabled` is set to false. On Linux it uses
//! only the profile's store, unless the distribution loads the p11-kit trust
//! module (Fedora does), which shows the system store to Firefox.

use std::fs;
use std::path::{Path, PathBuf};

use crate::CaCert;
use crate::trust::{Runner, Store};

/// A Firefox profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The name from `profiles.ini`.
    pub name: String,
    /// The profile directory.
    pub path: PathBuf,
}

/// Directories that may hold a `profiles.ini`, for this operating system.
pub fn profile_roots(home: &Path) -> Vec<PathBuf> {
    if cfg!(windows) {
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData/Roaming"));
        vec![appdata.join("Mozilla/Firefox")]
    } else if cfg!(target_os = "macos") {
        vec![home.join("Library/Application Support/Firefox")]
    } else {
        vec![
            home.join(".mozilla/firefox"),
            home.join("snap/firefox/common/.mozilla/firefox"),
            home.join(".var/app/org.mozilla.firefox/.mozilla/firefox"),
        ]
    }
}

/// All profiles of the user whose home is `home`.
pub fn profiles(home: &Path) -> Vec<Profile> {
    let mut v = Vec::new();
    for root in profile_roots(home) {
        if let Ok(text) = fs::read_to_string(root.join("profiles.ini")) {
            v.extend(parse_profiles_ini(&root, &text));
        }
    }
    v
}

/// The profiles listed in a `profiles.ini` found in `root`.
pub fn parse_profiles_ini(root: &Path, text: &str) -> Vec<Profile> {
    #[derive(Default)]
    struct Section {
        profile: bool,
        name: Option<String>,
        path: Option<String>,
        relative: bool,
    }
    fn finish(s: Section, root: &Path, out: &mut Vec<Profile>) {
        if let (true, Some(path)) = (s.profile, s.path) {
            let path = if s.relative {
                root.join(path)
            } else {
                PathBuf::from(path)
            };
            out.push(Profile {
                name: s.name.unwrap_or_default(),
                path,
            });
        }
    }
    let mut out = Vec::new();
    let mut cur = Section::default();
    for line in text.lines() {
        let line = line.trim();
        if let Some(head) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            finish(std::mem::take(&mut cur), root, &mut out);
            cur.profile = head.starts_with("Profile");
            cur.relative = true;
        } else if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "Name" => cur.name = Some(v.trim().to_owned()),
                "Path" => cur.path = Some(v.trim().to_owned()),
                "IsRelative" => cur.relative = v.trim() != "0",
                _ => {}
            }
        }
    }
    finish(cur, root, &mut out);
    out
}

/// Whether a profile trusts the CA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trust {
    /// It does; the text says through which store.
    Trusted(&'static str),
    /// It does not; the text says why and what to do.
    NotTrusted(String),
}

/// The value of `security.enterprise_roots.enabled` set in the profile, if
/// any. `user.js` is applied after `prefs.js`, so it wins.
pub fn enterprise_roots_pref(profile: &Path) -> Option<bool> {
    let mut value = None;
    for f in ["prefs.js", "user.js"] {
        let Ok(text) = fs::read_to_string(profile.join(f)) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with("user_pref(\"security.enterprise_roots.enabled\"") {
                if line.contains("true") {
                    value = Some(true);
                } else if line.contains("false") {
                    value = Some(false);
                }
            }
        }
    }
    value
}

/// True if the profile loads the p11-kit trust module, which gives Firefox
/// the system store on Linux.
pub fn uses_p11_kit(profile: &Path) -> bool {
    fs::read_to_string(profile.join("pkcs11.txt")).is_ok_and(|t| t.contains("p11-kit-trust"))
}

/// Whether `profile` trusts `cert`. `in_system_store` is the result of
/// checking the system store.
pub fn check(profile: &Profile, cert: &CaCert, in_system_store: bool, r: &dyn Runner) -> Trust {
    let own = Store::Nss {
        dir: profile.path.clone(),
        create: false,
    };
    if own.is_installed(cert, r).unwrap_or(false) {
        return Trust::Trusted("the profile's own certificate store");
    }
    let os_roots = if cfg!(any(windows, target_os = "macos")) {
        match enterprise_roots_pref(&profile.path) {
            Some(false) => {
                return Trust::NotTrusted(
                    "security.enterprise_roots.enabled is false; set it to true or install \
                     the CA in the profile"
                        .into(),
                );
            }
            _ => true,
        }
    } else {
        uses_p11_kit(&profile.path)
    };
    match (os_roots, in_system_store) {
        (true, true) => Trust::Trusted("the system store"),
        (true, false) => Trust::NotTrusted("the CA is not in the system store".into()),
        (false, _) => Trust::NotTrusted(
            "this Firefox uses only its own store; install the CA in the profile".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_ini() {
        let ini = "[Install4F96D1932A9F858E]\nDefault=x.default-release\nLocked=1\n\n\
                   [Profile1]\nName=default\nIsRelative=1\nPath=a1.default\n\n\
                   [Profile0]\nName=work\nIsRelative=0\nPath=/srv/ff/work\nDefault=1\n\n\
                   [General]\nStartWithLastProfile=1\nVersion=2\n";
        let p = parse_profiles_ini(Path::new("/h/ff"), ini);
        assert_eq!(
            p,
            vec![
                Profile {
                    name: "default".into(),
                    path: "/h/ff/a1.default".into()
                },
                Profile {
                    name: "work".into(),
                    path: "/srv/ff/work".into()
                },
            ]
        );
    }

    #[test]
    fn prefs() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(enterprise_roots_pref(d.path()), None);
        fs::write(
            d.path().join("prefs.js"),
            "user_pref(\"a\", 1);\nuser_pref(\"security.enterprise_roots.enabled\", true);\n",
        )
        .unwrap();
        assert_eq!(enterprise_roots_pref(d.path()), Some(true));
        fs::write(
            d.path().join("user.js"),
            "user_pref(\"security.enterprise_roots.enabled\", false);\n",
        )
        .unwrap();
        assert_eq!(enterprise_roots_pref(d.path()), Some(false));
        assert!(!uses_p11_kit(d.path()));
        fs::write(
            d.path().join("pkcs11.txt"),
            "library=/usr/lib64/pkcs11/p11-kit-trust.so\nname=p11-kit-trust\n",
        )
        .unwrap();
        assert!(uses_p11_kit(d.path()));
    }
}
