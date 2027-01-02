// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The local admin token: a random secret in the data folder that every
//! request on the local door must carry. Whoever can read the data folder
//! (the service account, root, an administrator) can use that door; a web
//! page cannot. Paired devices use the remote door instead.

use std::fs;
use std::io::Write;
use std::path::Path;

use aws_lc_rs::rand::SecureRandom;

use crate::{Error, Result};

/// Read the token, or create it (mode 0600 on Unix) on first start.
pub fn ensure(path: &Path) -> Result<String> {
    let io = |e| Error::Io(path.to_path_buf(), e);
    match fs::read_to_string(path) {
        Ok(s) => {
            let t = s.trim();
            if t.len() < 32 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Config(format!(
                    "{} does not hold a token; remove it to make a new one",
                    path.display()
                )));
            }
            Ok(t.to_string())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut b = [0u8; 32];
            aws_lc_rs::rand::SystemRandom::new()
                .fill(&mut b)
                .map_err(|_| Error::Config("no system randomness".into()))?;
            let t: String = b.iter().map(|x| format!("{x:02x}")).collect();
            let mut o = fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(path).map_err(io)?;
            f.write_all(format!("{t}\n").as_bytes()).map_err(io)?;
            f.sync_all().map_err(io)?;
            Ok(t)
        }
        Err(e) => Err(io(e)),
    }
}

/// Compare without stopping at the first difference.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_once_then_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("admin.token");
        let t = ensure(&p).unwrap();
        assert_eq!(t.len(), 64);
        assert_eq!(ensure(&p).unwrap(), t);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::write(&p, "short\n").unwrap();
        assert!(ensure(&p).is_err());
        assert!(same(b"abc", b"abc") && !same(b"abc", b"abd") && !same(b"ab", b"abc"));
    }
}
