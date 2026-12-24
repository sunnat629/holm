#![forbid(unsafe_code)]
//! The Windows session (feature `gui-window`).
//!
//! [`LockEvents`] asks Windows about twice a second whether the screen is locked or
//! another user has taken it. Asking needs no hidden window and no callback, and an answer
//! that is missed once is seen the next time. Sleep is seen by the wall-clock check, which
//! works because [`crate::clock::SystemClock`] stands still during sleep.

use std::cell::Cell;
use std::time::{Duration, Instant};

use crate::win32;

/// How often Windows is asked.
const EVERY: Duration = Duration::from_millis(500);

/// Seconds east of UTC for the local time zone now. For display only (the list's
/// "updated" time); stored data stays UTC.
#[must_use]
pub fn utc_offset_secs() -> i32 {
    win32::utc_offset_secs()
}

/// Not asked here: egui keeps this up to date on Windows itself, so the caller uses that.
#[must_use]
pub fn is_minimised<W>(_window: &W) -> Option<bool> {
    None
}

/// The OS events that lock the vault: the screen locked, or another user at the screen.
pub struct LockEvents {
    /// When Windows was last asked.
    asked: Cell<Option<Instant>>,
}

impl LockEvents {
    /// Ready to be asked. Always `Some`; the shape is the same on every system.
    #[must_use]
    pub fn install() -> Option<LockEvents> {
        Some(LockEvents {
            asked: Cell::new(None),
        })
    }

    /// Whether the user is away from the screen now. False between two questions, and when
    /// Windows does not say. It stays true for as long as the screen is locked.
    #[must_use]
    pub fn take(&self) -> bool {
        if self.asked.get().is_some_and(|t| t.elapsed() < EVERY) {
            return false;
        }
        self.asked.set(Some(Instant::now()));
        win32::session_away() == Some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_at_most_twice_a_second() {
        let events = LockEvents::install().unwrap();
        let _ = events.take();
        assert!(
            !events.take(),
            "the second question is too soon to be asked"
        );
    }

    #[test]
    fn utc_offset_is_within_range() {
        assert!(utc_offset_secs().abs() <= 64_800);
    }
}
