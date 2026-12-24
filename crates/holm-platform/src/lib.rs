//! Holm platform code: everything that talks to the operating system.
//!
//! For now this is [`fs_store`], the vault file on disk with durable writes,
//! [`paths`], where the vault lives by default, [`lock`], one Holm at a time per
//! vault folder, and [`private_file`], the owner-only export file and the capped read
//! of an import file. [`transfer`] is the one import and export flow shared by the CLI
//! and the GUI. All five use the standard library only. The optional
//! `gui-window` feature adds `window`: the window's minimised state, the local time offset
//! and the sleep and screen lock events, from AppKit on macOS, D-Bus on Linux and the
//! session state on Windows. [`clock`] is the real clock, which leaves sleep out on every
//! system. The optional `tty` feature (holm-cli) adds [`tty`]: the no-echo password prompt
//! on the controlling terminal or the Windows console. The optional `clipboard`
//! feature (holm-cli, holm-gui) adds [`clipboard`]: the system clipboard, with every copy
//! marked for clipboard history tools to leave out, through arboard's safe API. [`clip_clear`] is the one clear rule shared by
//! the CLI, the shell and the GUI, behind a small `Clip` trait so tests use a fake.
//! [`prefs`] keeps device preferences that are not part of a vault, and [`capture`] hides
//! the app's windows from screenshots and screen sharing (macOS and Windows with
//! `gui-window`; elsewhere it reports `Unsupported`). [`hardening`] turns off core dumps at process start so a crash
//! cannot write secrets to disk. [`zeroing_alloc`] is a global allocator that wipes every
//! block before it is freed.

// `unsafe` is denied crate-wide in every build. Every other module carries its own
// `#![forbid(unsafe_code)]`. The only modules that allow it are `zeroing_alloc`,
// `window` on macOS and Linux (with `gui-window`) and `win32` (Windows), each block with a
// `// SAFETY:` comment.
#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod capture;
pub mod clip_clear;
#[cfg(feature = "clipboard")]
pub mod clipboard;
pub mod clock;
pub mod fs_store;
pub mod hardening;
pub mod lock;
pub mod paths;
pub mod prefs;
pub mod private_file;
pub mod transfer;
#[cfg(feature = "tty")]
pub mod tty;
#[cfg(windows)]
pub mod win32;
#[cfg(feature = "gui-window")]
#[cfg_attr(windows, path = "window_windows.rs")]
#[cfg_attr(all(unix, not(target_os = "macos")), path = "window_linux.rs")]
pub mod window;
pub mod zeroing_alloc;

#[cfg(test)]
pub(crate) mod test_support {
    #![forbid(unsafe_code)]
    //! Helpers shared by this crate's unit tests.

    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// Held while a test runs a child process, and by a test that needs a dropped
    /// lock to be free at once. A child process briefly holds copies of this
    /// process's open files (until its `exec` closes them), and a copy keeps a
    /// `File::try_lock` lock alive after the test drops its own handle.
    static CHILD_PROCESSES: Mutex<()> = Mutex::new(());

    /// Waits until no test is starting a child process, and blocks new ones until
    /// the guard drops.
    pub(crate) fn no_child_processes() -> MutexGuard<'static, ()> {
        CHILD_PROCESSES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates a FIFO at `path` with the `mkfifo` tool (std has no `mkfifo`).
    #[cfg(unix)]
    pub(crate) fn make_fifo(path: &std::path::Path) {
        let _guard = no_child_processes();
        let made = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(made.success());
    }
}
