// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! Paired devices, the one pending pairing code, and the audit log
//! (step 1i).
//!
//! - The devices are in `<data>/devices.json`, written whole to a new file
//!   that then replaces the old one. A certificate device is known by the
//!   SHA-256 of its certificate, a token device by the SHA-256 of its
//!   token; the server keeps neither a device key nor a token.
//! - A pairing code lives in memory only, for 10 minutes. A new code
//!   replaces one not yet used. Three wrong confirmations end it, so an
//!   attacker gets three guesses at 8 digits.
//! - The audit log is `<data>/audit.jsonl`, one JSON line per entry,
//!   appended and flushed to disk before the answer goes out.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aws_lc_rs::rand::SecureRandom;
use ferovault_api::{self as api, AuditEntry, Device, DeviceKind, Role};
use ferovault_pairing as pairing;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// How long a pairing code works.
pub const CODE_TTL_MS: i64 = 10 * 60 * 1000;
/// Wrong confirmations before a code stops working.
pub const MAX_FAILURES: u32 = 3;
/// Pairing exchanges started on one code.
pub const MAX_STARTS: u32 = 10;
/// How long a started exchange waits for its finish.
pub const SESSION_TTL_MS: i64 = 60 * 1000;

/// Origins a token device (the browser extension) may pair from.
pub const EXTENSION_SCHEMES: [&str; 3] = [
    "chrome-extension://",
    "moz-extension://",
    "safari-web-extension://",
];

/// A device as stored.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Record {
    #[serde(flatten)]
    device: Device,
    /// SHA-256 of the client certificate, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cert_sha256: Option<String>,
    /// SHA-256 of the token, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token_sha256: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct File {
    devices: Vec<Record>,
}

struct Pending {
    code: String,
    name: String,
    role: Role,
    expires_at: i64,
    failures: u32,
    starts: u32,
    /// Numbers the code, so sessions of a replaced code are void.
    generation: u64,
}

struct Session {
    key: pairing::Key,
    generation: u64,
    started: i64,
}

struct State {
    file: File,
    pending: Option<Pending>,
    generation: u64,
    sessions: HashMap<String, Session>,
    audit_seq: u64,
}

/// Who made a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    /// The device id, or "local".
    pub id: String,
    /// The device's name.
    pub name: String,
    /// What it may do.
    pub role: Role,
}

impl Who {
    /// The local door: an administrator.
    pub fn local() -> Self {
        Self {
            id: "local".into(),
            name: "local admin token".into(),
            role: Role::Admin,
        }
    }
}

/// Why a device is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not a known device.
    Unknown,
    /// Revoked.
    Revoked(Who),
    /// A token from the wrong origin.
    Origin(Who),
}

/// Step 4's input.
pub struct Finish<'a> {
    /// The session from step 2.
    pub session: &'a str,
    /// The SHA-256 of this server's remote-door certificate.
    pub server_cert_sha256: &'a [u8; 32],
    /// The device's certificate request; None for a token device.
    pub csr: Option<&'a str>,
    /// The request's Origin header.
    pub origin: Option<&'a str>,
    /// The device's confirmation.
    pub confirm: &'a [u8],
    /// Now, ms since 1970.
    pub now: i64,
}

/// What a finished pairing hands the device.
pub struct NewDevice {
    /// The device.
    pub device: Device,
    /// Its token, for a token device.
    pub token: Option<String>,
    /// The shared key, to confirm the answer.
    pub key: pairing::Key,
}

/// Why a pairing step failed.
#[derive(Debug, PartialEq, Eq)]
pub enum PairError {
    /// No code, or it expired, or it was used up.
    NoCode,
    /// No such exchange, or it expired.
    NoSession,
    /// A bad message.
    Bad(String),
    /// Wrong code or certificate. `left` tries remain.
    Mismatch {
        /// Tries left on the code.
        left: u32,
    },
}

/// The devices, the pending code and the audit log.
pub struct Devices {
    path: PathBuf,
    audit: PathBuf,
    state: Mutex<State>,
}

/// Random bytes as hex.
pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("the operating system's random source");
    pairing::hex(&b)
}

fn random_code() -> String {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    loop {
        let mut b = [0u8; 4];
        rng.fill(&mut b)
            .expect("the operating system's random source");
        let n = u32::from_le_bytes(b);
        // Below the largest multiple of 10^8, so every code is as likely.
        if n < 4_200_000_000 {
            return format!("{:08}", n % 100_000_000);
        }
    }
}

impl Devices {
    /// Open `devices.json` and `audit.jsonl` in `data`.
    pub fn open(data: &Path) -> Result<Self> {
        let path = data.join("devices.json");
        let audit = data.join("audit.jsonl");
        let file = match fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => File::default(),
            Err(e) => return Err(Error::Io(path, e)),
        };
        let audit_seq = match fs::read_to_string(&audit) {
            Ok(s) => s.lines().filter(|l| !l.trim().is_empty()).count() as u64,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(Error::Io(audit, e)),
        };
        Ok(Self {
            path,
            audit,
            state: Mutex::new(State {
                file,
                pending: None,
                generation: 0,
                sessions: HashMap::new(),
                audit_seq,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, file: &File) -> Result<()> {
        let tmp = self.path.with_extension("json.new");
        let io = |e| Error::Io(tmp.clone(), e);
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(io)?;
        f.write_all(&serde_json::to_vec_pretty(file).expect("devices serialise"))
            .map_err(io)?;
        f.sync_all().map_err(io)?;
        drop(f);
        fs::rename(&tmp, &self.path).map_err(|e| Error::Io(self.path.clone(), e))
    }

    /// Every device, revoked ones too.
    pub fn list(&self) -> Vec<Device> {
        self.lock()
            .file
            .devices
            .iter()
            .map(|r| r.device.clone())
            .collect()
    }

    /// The device with this client certificate.
    pub fn by_cert(&self, cert_sha256: &[u8; 32]) -> Result<Who, Refused> {
        let fp = pairing::hex(cert_sha256);
        let s = self.lock();
        let r = s
            .file
            .devices
            .iter()
            .find(|r| r.cert_sha256.as_deref() == Some(fp.as_str()))
            .ok_or(Refused::Unknown)?;
        let who = who(r);
        if r.device.revoked_at.is_some() {
            return Err(Refused::Revoked(who));
        }
        Ok(who)
    }

    /// The device with this token, sent from `origin`.
    pub fn by_token(&self, token: &str, origin: Option<&str>) -> Result<Who, Refused> {
        let h = pairing::hex(&pairing::sha256(token.trim().as_bytes()));
        let s = self.lock();
        let r = s
            .file
            .devices
            .iter()
            .find(|r| {
                r.token_sha256
                    .as_deref()
                    .is_some_and(|t| crate::token::same(t.as_bytes(), h.as_bytes()))
            })
            .ok_or(Refused::Unknown)?;
        let who = who(r);
        if r.device.revoked_at.is_some() {
            return Err(Refused::Revoked(who));
        }
        if r.device.origin.as_deref() != origin {
            return Err(Refused::Origin(who));
        }
        Ok(who)
    }

    /// Revoke a device; it is refused from the next request on, also on
    /// a connection already open. Revoking twice keeps the first time.
    pub fn revoke(&self, id: &str, now: i64) -> Result<Option<Device>> {
        let mut s = self.lock();
        let Some(i) = s.file.devices.iter().position(|r| r.device.id == id) else {
            return Ok(None);
        };
        if s.file.devices[i].device.revoked_at.is_none() {
            s.file.devices[i].device.revoked_at = Some(now);
            self.save(&s.file)?;
        }
        Ok(Some(s.file.devices[i].device.clone()))
    }

    /// Make a new code; it replaces one not yet used.
    pub fn new_code(&self, name: String, role: Role, now: i64) -> (String, i64) {
        let mut s = self.lock();
        s.generation += 1;
        let code = random_code();
        let expires_at = now + CODE_TTL_MS;
        s.pending = Some(Pending {
            code: code.clone(),
            name,
            role,
            expires_at,
            failures: 0,
            starts: 0,
            generation: s.generation,
        });
        s.sessions.clear();
        (code, expires_at)
    }

    /// Cancel the pending code. True if there was one.
    pub fn cancel_code(&self) -> bool {
        let mut s = self.lock();
        s.sessions.clear();
        s.pending.take().is_some()
    }

    /// Step 2 of the exchange: the device's message in, the session and
    /// the server's message out.
    pub fn pair_start(&self, device_msg: &[u8], now: i64) -> Result<(String, Vec<u8>), PairError> {
        let mut s = self.lock();
        s.sessions.retain(|_, x| now - x.started < SESSION_TTL_MS);
        let p = live(&mut s.pending, now).ok_or(PairError::NoCode)?;
        if p.starts >= MAX_STARTS {
            s.pending = None;
            return Err(PairError::NoCode);
        }
        p.starts += 1;
        let generation = p.generation;
        let (srv, msg) =
            pairing::Server::start(&p.code).map_err(|e| PairError::Bad(e.to_string()))?;
        let key = srv
            .finish(device_msg)
            .map_err(|e| PairError::Bad(e.to_string()))?;
        let session = random_hex(16);
        s.sessions.insert(
            session.clone(),
            Session {
                key,
                generation,
                started: now,
            },
        );
        Ok((session, msg))
    }

    /// Step 4: check the device's confirmation for this server's
    /// certificate, then add the device. `csr` present: a certificate
    /// device, whose certificate `sign` makes (it gets the new id);
    /// absent: a token device from `origin`.
    pub fn pair_finish(
        &self,
        f: Finish<'_>,
        sign: impl FnOnce(&str, &str) -> Result<Vec<u8>, String>,
    ) -> Result<(NewDevice, Option<Vec<u8>>), PairError> {
        let Finish {
            session,
            server_cert_sha256,
            csr,
            origin,
            confirm,
            now,
        } = f;
        let mut s = self.lock();
        let sess = s.sessions.remove(session).ok_or(PairError::NoSession)?;
        if now - sess.started >= SESSION_TTL_MS {
            return Err(PairError::NoSession);
        }
        let generation = sess.generation;
        let p = live(&mut s.pending, now)
            .filter(|p| p.generation == generation)
            .ok_or(PairError::NoCode)?;
        let data = api::PairFinish::confirmed(session, csr);
        if sess
            .key
            .check_device(server_cert_sha256, &data, confirm)
            .is_err()
        {
            p.failures += 1;
            let left = MAX_FAILURES.saturating_sub(p.failures);
            if left == 0 {
                s.pending = None;
                s.sessions.clear();
            }
            return Err(PairError::Mismatch { left });
        }
        // The code is used up whatever happens next.
        let p = s.pending.take().expect("checked above");
        s.sessions.clear();
        let id = random_hex(8);
        let (kind, cert, token, origin) = match csr {
            Some(csr) => {
                let der = sign(csr, &id).map_err(PairError::Bad)?;
                (DeviceKind::Certificate, Some(der), None, None)
            }
            None => {
                let o = origin
                    .filter(|o| EXTENSION_SCHEMES.iter().any(|s| o.starts_with(s)))
                    .ok_or_else(|| {
                        PairError::Bad(
                            "a device without a certificate request must be a browser \
                             extension and send its Origin"
                                .into(),
                        )
                    })?;
                (
                    DeviceKind::Token,
                    None,
                    Some(random_hex(32)),
                    Some(o.to_string()),
                )
            }
        };
        let device = Device {
            id,
            name: p.name,
            role: p.role,
            kind,
            origin,
            paired_at: now,
            revoked_at: None,
        };
        s.file.devices.push(Record {
            device: device.clone(),
            cert_sha256: cert.as_deref().map(|d| pairing::hex(&pairing::sha256(d))),
            token_sha256: token
                .as_deref()
                .map(|t| pairing::hex(&pairing::sha256(t.as_bytes()))),
        });
        if let Err(e) = self.save(&s.file) {
            s.file.devices.pop();
            return Err(PairError::Bad(e.to_string()));
        }
        Ok((
            NewDevice {
                device,
                token,
                key: sess.key,
            },
            cert,
        ))
    }

    /// Append to the audit log and flush it to disk.
    pub fn audit(
        &self,
        who: Option<&Who>,
        action: &str,
        status: u16,
        detail: Option<String>,
        now: i64,
    ) {
        let mut s = self.lock();
        s.audit_seq += 1;
        let e = AuditEntry {
            seq: s.audit_seq,
            at: now,
            device: who.map_or(String::new(), |w| w.id.clone()),
            name: who.map_or(String::new(), |w| w.name.clone()),
            action: action.into(),
            status,
            detail,
        };
        let line = serde_json::to_string(&e).expect("an entry serialises") + "\n";
        let r = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.audit)
            .and_then(|mut f| {
                f.write_all(line.as_bytes())?;
                f.sync_data()
            });
        if let Err(e) = r {
            tracing::error!(error = %e, file = %self.audit.display(), "cannot write the audit log");
        }
    }

    /// Audit entries older than `before` (a seq), newest first.
    pub fn audit_page(&self, before: Option<u64>, limit: usize) -> Result<api::AuditPage> {
        let _s = self.lock();
        let text = match fs::read_to_string(&self.audit) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(Error::Io(self.audit.clone(), e)),
        };
        let mut entries: Vec<AuditEntry> = text
            .lines()
            .rev()
            .filter_map(|l| serde_json::from_str(l).ok())
            .filter(|e: &AuditEntry| before.is_none_or(|b| e.seq < b))
            .take(limit)
            .collect();
        entries.shrink_to_fit();
        let next = (entries.len() == limit)
            .then(|| entries.last().map(|e| e.seq))
            .flatten();
        Ok(api::AuditPage { entries, next })
    }
}

fn who(r: &Record) -> Who {
    Who {
        id: r.device.id.clone(),
        name: r.device.name.clone(),
        role: r.device.role,
    }
}

/// The pending code if it still works; an expired one is dropped.
fn live(p: &mut Option<Pending>, now: i64) -> Option<&mut Pending> {
    if p.as_ref().is_some_and(|p| now >= p.expires_at) {
        *p = None;
    }
    p.as_mut()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: [u8; 32] = [3; 32];

    fn sign(_: &str, _: &str) -> Result<Vec<u8>, String> {
        Ok(b"cert".to_vec())
    }

    /// Run a device through start and finish with `code`; the result.
    fn pair(d: &Devices, code: &str, now: i64, fp: [u8; 32]) -> Result<NewDevice, PairError> {
        let (dev, m) = pairing::Device::start(code).unwrap();
        let (session, sm) = d.pair_start(&m, now)?;
        let k = dev.finish(&sm).unwrap();
        let c = k.device_confirm(&fp, &api::PairFinish::confirmed(&session, Some("csr")));
        d.pair_finish(
            Finish {
                session: &session,
                server_cert_sha256: &FP,
                csr: Some("csr"),
                origin: None,
                confirm: &c,
                now,
            },
            sign,
        )
        .map(|x| x.0)
    }

    fn other(code: &str) -> String {
        format!("{:08}", (code.parse::<u32>().unwrap() + 1) % 100_000_000)
    }

    #[test]
    fn a_code_pairs_once() {
        let dir = tempfile::tempdir().unwrap();
        let d = Devices::open(dir.path()).unwrap();
        let (code, exp) = d.new_code("laptop".into(), Role::Viewer, 0);
        assert_eq!(exp, CODE_TTL_MS);
        let n = pair(&d, &code, 1, FP).unwrap();
        assert_eq!(n.device.role, Role::Viewer);
        assert_eq!(n.device.kind, DeviceKind::Certificate);
        assert!(matches!(pair(&d, &code, 2, FP), Err(PairError::NoCode)));
        // It is on disk.
        let again = Devices::open(dir.path()).unwrap();
        assert_eq!(again.list().len(), 1);
        let who = again.by_cert(&pairing::sha256(b"cert")).unwrap();
        assert_eq!(who.role, Role::Viewer);
    }

    #[test]
    fn three_wrong_tries_end_a_code() {
        let dir = tempfile::tempdir().unwrap();
        let d = Devices::open(dir.path()).unwrap();
        let (code, _) = d.new_code("x".into(), Role::Admin, 0);
        let wrong = other(&code);
        assert_eq!(
            pair(&d, &wrong, 1, FP).err(),
            Some(PairError::Mismatch { left: 2 })
        );
        assert_eq!(
            pair(&d, &wrong, 1, FP).err(),
            Some(PairError::Mismatch { left: 1 })
        );
        assert_eq!(
            pair(&d, &wrong, 1, FP).err(),
            Some(PairError::Mismatch { left: 0 })
        );
        // The right code no longer works.
        assert!(matches!(pair(&d, &code, 1, FP), Err(PairError::NoCode)));
        assert!(d.list().is_empty());
    }

    #[test]
    fn a_code_expires_and_a_new_one_replaces_it() {
        let dir = tempfile::tempdir().unwrap();
        let d = Devices::open(dir.path()).unwrap();
        let (code, exp) = d.new_code("x".into(), Role::Admin, 0);
        assert!(matches!(pair(&d, &code, exp, FP), Err(PairError::NoCode)));
        // Control: a moment before, it works.
        let (old, _) = d.new_code("x".into(), Role::Admin, 0);
        let (new, exp) = d.new_code("y".into(), Role::Admin, 0);
        if old != new {
            assert!(matches!(
                pair(&d, &old, 1, FP),
                Err(PairError::Mismatch { .. })
            ));
        }
        assert_eq!(pair(&d, &new, exp - 1, FP).unwrap().device.name, "y");
    }

    #[test]
    fn another_certificate_is_a_wrong_try() {
        let dir = tempfile::tempdir().unwrap();
        let d = Devices::open(dir.path()).unwrap();
        let (code, _) = d.new_code("x".into(), Role::Admin, 0);
        assert_eq!(
            pair(&d, &code, 1, [9; 32]).err(),
            Some(PairError::Mismatch { left: 2 })
        );
        assert!(pair(&d, &code, 1, FP).is_ok());
    }

    #[test]
    fn tokens_need_their_origin_and_revocation_holds() {
        let dir = tempfile::tempdir().unwrap();
        let d = Devices::open(dir.path()).unwrap();
        let (code, _) = d.new_code("ext".into(), Role::Archiver, 0);
        let (dev, m) = pairing::Device::start(&code).unwrap();
        let (session, sm) = d.pair_start(&m, 1).unwrap();
        let k = dev.finish(&sm).unwrap();
        let c = k.device_confirm(&FP, &api::PairFinish::confirmed(&session, None));
        // A web page origin is not an extension.
        let r = d.pair_finish(
            Finish {
                session: &session,
                server_cert_sha256: &FP,
                csr: None,
                origin: Some("https://evil.example"),
                confirm: &c,
                now: 1,
            },
            sign,
        );
        assert!(matches!(r, Err(PairError::Bad(_))));
        let (code, _) = d.new_code("ext".into(), Role::Archiver, 0);
        let (dev, m) = pairing::Device::start(&code).unwrap();
        let (session, sm) = d.pair_start(&m, 1).unwrap();
        let k = dev.finish(&sm).unwrap();
        let c = k.device_confirm(&FP, &api::PairFinish::confirmed(&session, None));
        let o = "moz-extension://1234";
        let (n, cert) = d
            .pair_finish(
                Finish {
                    session: &session,
                    server_cert_sha256: &FP,
                    csr: None,
                    origin: Some(o),
                    confirm: &c,
                    now: 1,
                },
                sign,
            )
            .unwrap();
        assert!(cert.is_none());
        let t = n.token.unwrap();
        assert_eq!(d.by_token(&t, Some(o)).unwrap().role, Role::Archiver);
        assert!(matches!(d.by_token(&t, None), Err(Refused::Origin(_))));
        assert!(matches!(
            d.by_token(&t, Some("moz-extension://5678")),
            Err(Refused::Origin(_))
        ));
        assert_eq!(d.by_token("nope", Some(o)), Err(Refused::Unknown));
        d.revoke(&n.device.id, 5).unwrap().unwrap();
        assert!(matches!(d.by_token(&t, Some(o)), Err(Refused::Revoked(_))));
        assert_eq!(d.list()[0].revoked_at, Some(5));
        assert!(d.revoke("nope", 5).unwrap().is_none());
    }

    #[test]
    fn the_audit_log_pages_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let d = Devices::open(dir.path()).unwrap();
        for i in 0..5 {
            d.audit(Some(&Who::local()), &format!("a{i}"), 200, None, i);
        }
        let p = d.audit_page(None, 2).unwrap();
        assert_eq!(p.entries.iter().map(|e| e.seq).collect::<Vec<_>>(), [5, 4]);
        let p = d.audit_page(p.next, 10).unwrap();
        assert_eq!(
            p.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [3, 2, 1]
        );
        assert!(p.next.is_none());
        // Numbering goes on after a restart.
        let d = Devices::open(dir.path()).unwrap();
        d.audit(None, "b", 401, None, 9);
        assert_eq!(d.audit_page(None, 1).unwrap().entries[0].seq, 6);
    }

    #[test]
    fn codes_are_eight_digits() {
        for _ in 0..100 {
            let c = random_code();
            assert!(c.len() == 8 && c.bytes().all(|b| b.is_ascii_digit()), "{c}");
        }
    }
}
