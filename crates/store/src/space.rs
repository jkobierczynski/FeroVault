// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The free-space reserve: recording stops before the volume is full.
//!
//! The store asks the volume how much space is available (to an
//! unprivileged user) and refuses new blobs and captures while writing them
//! would leave less than the reserve. Everything else goes on: reading,
//! replay, deleting, cleanup and gc (which make room). Recording starts
//! again by itself once the volume has the reserve plus a margin free (a
//! twentieth of the reserve), so it does not flap at the edge.
//!
//! Asking the volume costs a system call, so the answer is reused: for at
//! most a second, and minus what this store wrote since, until 8 MiB were
//! written. Other programs writing to the volume in that second are not
//! seen until the next look.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::{Error, Result};

/// How much of the volume to leave free.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reserve {
    /// No reserve: write until the volume is full.
    Off,
    /// A number of bytes.
    Bytes(u64),
    /// A share of the volume's size, 0 to 100.
    Percent(f64),
}

impl Reserve {
    /// The reserve in bytes on a volume of `total` bytes.
    pub fn bytes(self, total: u64) -> u64 {
        match self {
            Self::Off => 0,
            Self::Bytes(b) => b,
            Self::Percent(p) => (total as f64 * p.clamp(0.0, 100.0) / 100.0) as u64,
        }
    }
}

/// Available and total bytes of the volume that holds a path.
pub type Probe = Arc<dyn Fn(&Path) -> std::io::Result<(u64, u64)> + Send + Sync>;

/// The volume as the operating system reports it.
pub fn system_probe() -> Probe {
    Arc::new(|p: &Path| Ok((fs4::available_space(p)?, fs4::total_space(p)?)))
}

/// The state of the reserve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space {
    /// Available bytes on the volume, at the last look.
    pub free: u64,
    /// The volume's size.
    pub total: u64,
    /// The reserve in bytes.
    pub reserve: u64,
    /// False while recording is stopped by the reserve.
    pub recording: bool,
    /// Times recording stopped since the store opened.
    pub stops: u64,
}

const REUSE_FOR: Duration = Duration::from_secs(1);
const REUSE_BYTES: u64 = 8 << 20;

struct Look {
    at: Instant,
    free: u64,
    total: u64,
    written: u64,
}

struct State {
    look: Option<Look>,
    recording: bool,
    stops: u64,
}

/// The reserve check of one store.
pub(crate) struct Guard {
    reserve: Reserve,
    probe: Probe,
    state: Mutex<State>,
}

impl Guard {
    pub(crate) fn new(reserve: Reserve, probe: Probe) -> Self {
        Self {
            reserve,
            probe,
            state: Mutex::new(State {
                look: None,
                recording: true,
                stops: 0,
            }),
        }
    }

    /// Room for `need` more bytes of recording? Counts them as written.
    pub(crate) fn room(&self, root: &Path, need: u64) -> Result<()> {
        if self.reserve == Reserve::Off {
            return Ok(());
        }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = s
            .look
            .as_ref()
            .is_some_and(|l| l.at.elapsed() < REUSE_FOR && l.written < REUSE_BYTES);
        if !fresh {
            let (free, total) = (self.probe)(root)?;
            s.look = Some(Look {
                at: Instant::now(),
                free,
                total,
                written: 0,
            });
        }
        let recording = s.recording;
        let l = s.look.as_mut().expect("a look");
        let free = l.free.saturating_sub(l.written);
        let reserve = self.reserve.bytes(l.total);
        // Stopped: start again only with a margin above the reserve.
        let needed = if recording {
            reserve
        } else {
            reserve + reserve / 20
        };
        if free.saturating_sub(need) < needed {
            if recording {
                s.recording = false;
                s.stops += 1;
            }
            return Err(Error::Reserve { free, reserve });
        }
        l.written += need;
        s.recording = true;
        Ok(())
    }

    /// Whether recording may go on. Costs no system call while it may;
    /// once stopped, looks at the volume at most once a second, so that
    /// recording starts again when room is made elsewhere.
    pub(crate) fn recording(&self, root: &Path) -> bool {
        {
            let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // Before the first look nothing is known: look.
            if s.recording && s.look.is_some() {
                return true;
            }
            if !s.recording && s.look.as_ref().is_some_and(|l| l.at.elapsed() < REUSE_FOR) {
                return false;
            }
        }
        self.space(root).is_ok_and(|s| s.recording)
    }

    /// The state, with a fresh look at the volume.
    pub(crate) fn space(&self, root: &Path) -> Result<Space> {
        let (free, total) = (self.probe)(root)?;
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let reserve = self.reserve.bytes(total);
        s.look = Some(Look {
            at: Instant::now(),
            free,
            total,
            written: 0,
        });
        // A look decides as a write would: below the reserve stops, the
        // reserve plus the margin starts again.
        if self.reserve != Reserve::Off {
            if s.recording && free < reserve {
                s.recording = false;
                s.stops += 1;
            } else if !s.recording && free >= reserve + reserve / 20 {
                s.recording = true;
            }
        }
        Ok(Space {
            free,
            total,
            reserve,
            recording: s.recording,
            stops: s.stops,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fake(free: Arc<AtomicU64>, looks: Arc<AtomicU64>) -> Probe {
        Arc::new(move |_| {
            looks.fetch_add(1, Ordering::SeqCst);
            Ok((free.load(Ordering::SeqCst), 1000 << 20))
        })
    }

    #[test]
    fn stops_at_the_reserve_and_starts_again_with_a_margin() {
        let (free, looks) = (
            Arc::new(AtomicU64::new(200 << 20)),
            Arc::new(AtomicU64::new(0)),
        );
        let g = Guard::new(Reserve::Bytes(100 << 20), fake(free.clone(), looks.clone()));
        let p = Path::new("/");
        // 100 MiB above the reserve: 99 MiB fit, then the next 2 MiB do not.
        // Writes are counted between looks, so this holds within a second.
        for _ in 0..99 {
            g.room(p, 1 << 20).unwrap();
            free.fetch_sub(1 << 20, Ordering::SeqCst);
        }
        assert!(looks.load(Ordering::SeqCst) >= 12, "a look per 8 MiB");
        let e = g.room(p, 2 << 20).unwrap_err();
        assert!(matches!(e, Error::Reserve { .. }), "{e}");
        assert!(!g.space(p).unwrap().recording);
        // Just above the reserve is not enough to start again...
        free.store(103 << 20, Ordering::SeqCst);
        assert!(g.room(p, 1).is_err());
        // ...the margin (a twentieth, 5 MiB) is.
        free.store(106 << 20, Ordering::SeqCst);
        let s = g.space(p).unwrap();
        assert!(s.recording);
        assert_eq!(s.stops, 1);
        g.room(p, 1 << 20).unwrap();
    }

    #[test]
    fn percent_and_off() {
        assert_eq!(Reserve::Percent(5.0).bytes(1000), 50);
        assert_eq!(Reserve::Percent(500.0).bytes(1000), 1000);
        assert_eq!(Reserve::Off.bytes(1000), 0);
        let (free, looks) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let g = Guard::new(Reserve::Off, fake(free, looks.clone()));
        g.room(Path::new("/"), 1 << 30).unwrap();
        assert_eq!(looks.load(Ordering::SeqCst), 0, "off never looks");
    }

    #[test]
    fn the_system_probe_sees_the_volume() {
        let d = tempfile::tempdir().unwrap();
        let (free, total) = system_probe()(d.path()).unwrap();
        assert!(total > 0 && free <= total, "{free} {total}");
    }
}
