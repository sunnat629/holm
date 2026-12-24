//! The system clipboard, for holm-cli's `--copy` and for holm-gui, through arboard's safe
//! API.
//!
//! Every copy asks clipboard history tools not to keep it: `org.nspasteboard.ConcealedType`
//! on macOS, `ExcludeClipboardContentFromMonitorProcessing` on Windows (which also keeps it
//! out of the cloud clipboard) and `x-kde-passwordManagerHint` on Linux. A tool can ignore
//! the mark. Reading the
//! clipboard back is only for [`ConcealedClipboard::check`]: the text goes straight
//! into a wiping buffer, is compared, and is dropped. Nothing here formats or logs a
//! clipboard value, and errors carry no library message.
//!
//! On Linux the clipboard is X11's, which Wayland desktops share through XWayland. The text
//! lives in Holm's own process there, so it is gone when Holm closes, unless the desktop's
//! clipboard manager took it over.
//!
//! Where there is no clipboard, such as a Linux machine with no desktop,
//! [`ConcealedClipboard::open`] returns [`ClipboardError::Unavailable`].

#![forbid(unsafe_code)]

use core::fmt;

use crate::clip_clear::Clip;

pub use crate::clip_clear::{ClipCheck, ClipboardError};

/// The open system clipboard.
pub struct ConcealedClipboard {
    inner: arboard::Clipboard,
}

impl fmt::Debug for ConcealedClipboard {
    // Hand-written: there is nothing to show, and never any text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConcealedClipboard")
    }
}

mod imp {
    use std::borrow::Cow;

    #[cfg(target_os = "macos")]
    use arboard::SetExtApple as _;
    #[cfg(all(unix, not(target_os = "macos")))]
    use arboard::SetExtLinux as _;
    #[cfg(windows)]
    use arboard::SetExtWindows as _;
    use zeroize::Zeroizing;

    use super::{ClipCheck, ClipboardError, ConcealedClipboard};

    impl ConcealedClipboard {
        /// Opens the system clipboard.
        ///
        /// # Errors
        /// [`ClipboardError::Unavailable`] if it can't be opened.
        pub fn open() -> Result<ConcealedClipboard, ClipboardError> {
            let inner = arboard::Clipboard::new().map_err(|_| ClipboardError::Unavailable)?;
            Ok(ConcealedClipboard { inner })
        }

        /// Puts `text` on the clipboard, marked concealed.
        ///
        /// # Errors
        /// [`ClipboardError::Refused`] if the clipboard did not take it.
        pub fn set(&mut self, text: &str) -> Result<(), ClipboardError> {
            // `Cow::Borrowed` hands arboard the caller's text without another Rust
            // copy; the system keeps its own, which Holm cannot wipe.
            let set = self.inner.set();
            #[cfg(not(windows))]
            let set = set.exclude_from_history();
            #[cfg(windows)]
            let set = set.exclude_from_monitoring();
            set.text(Cow::Borrowed(text))
                .map_err(|_| ClipboardError::Refused)
        }

        /// Whether the clipboard's text is exactly `text`. The text read back moves
        /// into a wiping buffer with no copy, and is dropped after the compare. No
        /// text on the clipboard (empty, or an image) is [`ClipCheck::Other`]; any
        /// other read error is [`ClipCheck::Unreadable`], never a guess.
        pub fn check(&mut self, text: &str) -> ClipCheck {
            match self.inner.get().text().map(Zeroizing::new) {
                Ok(now) if now.as_str() == text => ClipCheck::Holds,
                Ok(_) | Err(arboard::Error::ContentNotAvailable) => ClipCheck::Other,
                Err(_) => ClipCheck::Unreadable,
            }
        }

        /// The clipboard's text, in a buffer that wipes itself when dropped. `None`
        /// when it is empty, holds no text, or cannot be read. The `String` moves
        /// into the buffer with no copy in between.
        pub fn get_text(&mut self) -> Option<Zeroizing<String>> {
            self.inner.get().text().ok().map(Zeroizing::new)
        }

        /// Empties the clipboard. A failure is not reported here; callers check
        /// [`ConcealedClipboard::check`] afterwards.
        pub fn clear(&mut self) {
            let _ = self.inner.clear();
        }
    }
}

impl Clip for ConcealedClipboard {
    fn set(&mut self, text: &str) -> Result<(), ClipboardError> {
        ConcealedClipboard::set(self, text)
    }

    fn check(&mut self, text: &str) -> ClipCheck {
        ConcealedClipboard::check(self, text)
    }

    fn clear(&mut self) {
        ConcealedClipboard::clear(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_and_debug_hold_no_text() {
        assert_eq!(format!("{:?}", ClipboardError::Unavailable), "Unavailable");
        assert_eq!(format!("{:?}", ClipboardError::Refused), "Refused");
        if let Ok(clip) = ConcealedClipboard::open() {
            assert_eq!(format!("{clip:?}"), "ConcealedClipboard");
        }
    }

    /// Run by hand: `cargo test -p holm-platform --features clipboard
    /// real_round_trip -- --ignored`. It replaces what is on the clipboard.
    #[test]
    #[ignore = "uses the real clipboard"]
    fn real_round_trip() {
        let mut clip = ConcealedClipboard::open().unwrap();
        clip.set("holm-EXAMPLE-clip").unwrap();
        assert_eq!(clip.check("holm-EXAMPLE-clip"), ClipCheck::Holds);
        assert_eq!(clip.check("something else"), ClipCheck::Other);
        clip.clear();
        assert_eq!(clip.check("holm-EXAMPLE-clip"), ClipCheck::Other);
    }
}
