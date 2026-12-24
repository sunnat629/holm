//! The Linux window and session (feature `gui-window`).
//!
//! [`LockEvents`] listens on D-Bus for the moments the vault must lock: the computer going
//! to sleep and `loginctl lock-session` (from the system's login service), and the desktop's
//! screen lock (GNOME, KDE, Cinnamon, MATE and others, from the user's session). Each one
//! sets a shared flag that the app reads once per frame.
//!
//! A desktop with no D-Bus, or a screen locker that announces nothing (some minimal window
//! managers), sends no event. The idle lock and the wall-clock check for sleep still work
//! there. Another program of the same user could send a false event; all it can do is lock
//! the vault.

#![allow(
    unsafe_code,
    reason = "one call to `localtime_r`; std has no local time"
)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use zbus::MatchRule;
use zbus::blocking::{Connection, MessageIterator};
use zbus::message::Type;

/// The largest UTC offset we report, in seconds: 18 hours. Real zones stay within
/// +-14 hours; anything beyond this is treated as bad data and clamped.
const MAX_UTC_OFFSET_SECS: i32 = 64_800;

/// Seconds east of UTC for the local time zone now. For display only (the list's
/// "updated" time); stored data stays UTC. 0 (UTC) if it can't be read.
#[must_use]
pub fn utc_offset_secs() -> i32 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| libc::time_t::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    // SAFETY: all zeros is a valid `tm` (numbers and one pointer that may be null). Both
    // pointers are valid for the call, which keeps neither. It may read the `TZ` variable;
    // Holm never changes its environment, so nothing writes it at the same time.
    let offset = unsafe {
        let mut tm: libc::tm = core::mem::zeroed();
        if libc::localtime_r(&raw const now, &raw mut tm).is_null() {
            0
        } else {
            tm.tm_gmtoff
        }
    };
    i32::try_from(offset)
        .unwrap_or(0)
        .clamp(-MAX_UTC_OFFSET_SECS, MAX_UTC_OFFSET_SECS)
}

/// Not asked here: egui keeps this up to date on Linux itself, so the caller uses that.
#[must_use]
pub fn is_minimised<W>(_window: &W) -> Option<bool> {
    None
}

/// The login service's name on the system bus.
const LOGIND: &str = "org.freedesktop.login1";

/// Which signals to ask a bus for: sender, interface and signal name.
type Wanted = &'static [(Option<&'static str>, Option<&'static str>, &'static str)];

/// Sleep, and a lock asked for through the login service.
const SYSTEM: Wanted = &[
    (
        Some(LOGIND),
        Some("org.freedesktop.login1.Manager"),
        "PrepareForSleep",
    ),
    (Some(LOGIND), Some("org.freedesktop.login1.Session"), "Lock"),
];

/// The desktop's screen lock. Each desktop has its own interface name, all ending in
/// `.ScreenSaver`, so the name is checked in [`means_lock`].
const SESSION: Wanted = &[(None, None, "ActiveChanged")];

/// Whether a signal says that the vault must lock. `on` is its first value when that is
/// true or false: sleep and the screen lock also announce their end.
fn means_lock(interface: &str, member: &str, on: Option<bool>) -> bool {
    match member {
        "Lock" => interface == "org.freedesktop.login1.Session",
        "PrepareForSleep" => interface == "org.freedesktop.login1.Manager" && on == Some(true),
        "ActiveChanged" => interface.ends_with(".ScreenSaver") && on == Some(true),
        _ => false,
    }
}

/// The OS events that lock the vault: sleep and the screen lock.
///
/// One thread for each signal waits on D-Bus and sets one shared flag; it holds nothing
/// else, so a signal can never reach the vault itself.
pub struct LockEvents {
    /// Set by any thread, cleared by [`LockEvents::take`].
    flag: Arc<AtomicBool>,
}

impl LockEvents {
    /// Starts listening. A bus that can't be reached is left out without an error.
    #[must_use]
    pub fn install() -> Option<LockEvents> {
        let flag = Arc::new(AtomicBool::new(false));
        for (bus, wanted) in [
            (
                Connection::system as fn() -> zbus::Result<Connection>,
                SYSTEM,
            ),
            (Connection::session, SESSION),
        ] {
            let flag = Arc::downgrade(&flag);
            // Connecting can take a while on a broken system, so it happens off the main
            // thread too: the window never waits for it.
            let started = std::thread::Builder::new()
                .name("holm-lock-events".to_owned())
                .spawn(move || {
                    if let Ok(connection) = bus() {
                        watch_all(&connection, wanted, &flag);
                    }
                });
            if started.is_err() {
                return None;
            }
        }
        Some(LockEvents { flag })
    }

    /// Whether an event came since the last call. Reading resets it.
    #[must_use]
    pub fn take(&self) -> bool {
        self.flag.swap(false, Ordering::SeqCst)
    }
}

/// Watches every signal in `wanted`, each on its own thread, the last one on this one.
fn watch_all(connection: &Connection, wanted: Wanted, flag: &Weak<AtomicBool>) {
    std::thread::scope(|scope| {
        for signal in wanted {
            scope.spawn(move || watch(connection, *signal, flag));
        }
    });
}

/// Sets the flag for each lock signal, until the bus closes or the app is gone.
fn watch(
    connection: &Connection,
    (sender, interface, member): (Option<&str>, Option<&str>, &str),
    flag: &Weak<AtomicBool>,
) {
    let rule = || -> zbus::Result<MatchRule<'_>> {
        let mut rule = MatchRule::builder().msg_type(Type::Signal).member(member)?;
        if let Some(sender) = sender {
            rule = rule.sender(sender)?;
        }
        if let Some(interface) = interface {
            rule = rule.interface(interface)?;
        }
        Ok(rule.build())
    };
    let Ok(signals) = rule().and_then(|r| MessageIterator::for_match_rule(r, connection, None))
    else {
        return;
    };
    for signal in signals.flatten() {
        let header = signal.header();
        let (Some(interface), Some(member)) = (header.interface(), header.member()) else {
            continue;
        };
        let on = signal.body().deserialize::<bool>().ok();
        if means_lock(interface.as_str(), member.as_str(), on) {
            let Some(flag) = flag.upgrade() else {
                return;
            };
            flag.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_start_of_sleep_or_a_screen_lock_locks() {
        let manager = "org.freedesktop.login1.Manager";
        let session = "org.freedesktop.login1.Session";
        assert!(means_lock(manager, "PrepareForSleep", Some(true)));
        assert!(!means_lock(manager, "PrepareForSleep", Some(false)));
        assert!(means_lock(session, "Lock", None));
        assert!(!means_lock(session, "Unlock", None));
        for desktop in [
            "org.freedesktop.ScreenSaver",
            "org.gnome.ScreenSaver",
            "org.cinnamon.ScreenSaver",
            "org.mate.ScreenSaver",
        ] {
            assert!(means_lock(desktop, "ActiveChanged", Some(true)));
            assert!(!means_lock(desktop, "ActiveChanged", Some(false)));
            assert!(!means_lock(desktop, "ActiveChanged", None));
        }
        assert!(!means_lock(
            "org.example.Other",
            "ActiveChanged",
            Some(true)
        ));
    }

    #[test]
    fn utc_offset_is_within_range() {
        let offset = utc_offset_secs();
        assert!((-MAX_UTC_OFFSET_SECS..=MAX_UTC_OFFSET_SECS).contains(&offset));
    }

    /// Needs a session bus of its own, so it is run by hand:
    /// `dbus-run-session -- cargo test -p holm-platform --features gui-window
    /// screen_lock_signal -- --ignored`.
    #[test]
    #[ignore = "needs dbus-run-session and dbus-send"]
    fn screen_lock_signal_sets_the_flag_once() {
        let events = LockEvents::install().unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));
        assert!(!events.take());
        for (value, expected) in [("false", false), ("true", true)] {
            let sent = std::process::Command::new("dbus-send")
                .args([
                    "--session",
                    "--type=signal",
                    "/org/gnome/ScreenSaver",
                    "org.gnome.ScreenSaver.ActiveChanged",
                    &format!("boolean:{value}"),
                ])
                .status()
                .unwrap();
            assert!(sent.success());
            std::thread::sleep(std::time::Duration::from_millis(500));
            assert_eq!(events.take(), expected, "{value}");
            assert!(!events.take(), "reading resets it");
        }
    }
}
