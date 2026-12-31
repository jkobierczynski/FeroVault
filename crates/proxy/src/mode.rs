// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jurgen Kobierczynski

//! The five proxy modes from DESIGN.md.

/// How requests are answered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Fetched live, recorded if a rule matches.
    #[default]
    Live,
    /// Live, or the archived copy if the site fails or returns 404 or 410.
    LiveWithFallback,
    /// From the archive if it is there, otherwise live.
    ArchiveFirst,
    /// Only from the archive. Nothing reaches the network.
    Offline,
    /// Only from the archive, as of this time (milliseconds since the Unix
    /// epoch). Nothing reaches the network.
    TimeTravel(i64),
}

impl Mode {
    /// True for the modes that never touch the network.
    pub fn is_offline(self) -> bool {
        matches!(self, Mode::Offline | Mode::TimeTravel(_))
    }

    /// True for the modes that record what they fetch.
    pub fn records(self) -> bool {
        !self.is_offline()
    }

    /// The time to pick captures for: None means the newest.
    pub fn as_of(self) -> Option<i64> {
        match self {
            Mode::TimeTravel(t) => Some(t),
            _ => None,
        }
    }
}
