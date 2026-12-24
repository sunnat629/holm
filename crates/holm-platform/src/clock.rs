#![forbid(unsafe_code)]
//! The real clock for the session and the window.
//!
//! Holm notices that the computer slept by comparing two clocks: the wall clock, and one
//! that must stand still during sleep. `Instant` does that on macOS and Linux, so there
//! this is holm-core's own clock. On Windows `Instant` keeps counting through sleep, so
//! this one reads the "unbiased" clock instead.

#[cfg(not(windows))]
pub use holm_core::clock::SystemClock;
#[cfg(windows)]
pub use windows::SystemClock;

#[cfg(windows)]
mod windows {
    use std::time::Duration;

    use holm_core::clock::Clock;
    use holm_core::item::Timestamp;

    use crate::win32::awake_time;

    /// The real clock, whose monotonic side leaves sleep out.
    #[derive(Debug, Clone, Copy)]
    pub struct SystemClock {
        start: Duration,
        wall: holm_core::clock::SystemClock,
    }

    impl SystemClock {
        /// Starts the monotonic clock at zero.
        #[must_use]
        pub fn new() -> Self {
            Self {
                start: awake_time(),
                wall: holm_core::clock::SystemClock::new(),
            }
        }
    }

    impl Default for SystemClock {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Clock for SystemClock {
        fn now_unix(&self) -> Timestamp {
            self.wall.now_unix()
        }

        fn monotonic(&self) -> Duration {
            awake_time().saturating_sub(self.start)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SystemClock;
    use holm_core::clock::Clock as _;

    #[test]
    fn starts_near_zero_and_moves_forward() {
        let clock = SystemClock::new();
        assert!(clock.monotonic() < std::time::Duration::from_secs(5));
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(clock.monotonic() >= std::time::Duration::from_millis(20));
        assert!(clock.now_unix().0 > 1_700_000_000);
    }
}
