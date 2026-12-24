//! A pre-allocated, wiping buffer for a secret being typed.
//!
//! [`SecretInput`] is what the secret field widget (`widgets::secret_field`) types
//! into. It reserves its whole capacity once and never grows, so no reallocation leaves
//! an unwiped copy of the secret behind in freed memory. Every path that removes bytes
//! wipes them first, and the buffer is wiped when dropped. Moving the secret out
//! ([`SecretInput::take_master_password`], [`SecretInput::take_secret_text`]) hands over
//! the allocation itself, with no copy.
//!
//! Only [`SecretInput::push_str`] (one whole UTF-8 character at a time) and
//! [`SecretInput::from_secret`] / [`SecretInput::from_multiline_secret`] (a whole `&str`)
//! write bytes, so the contents are always valid UTF-8.
//!
//! A buffer is single-line or multiline, fixed when it is made. Typing into a single-line
//! buffer drops every control character. A multiline buffer keeps `\n` and `\r` and drops
//! every other control, `\0` included. Taking or clearing the contents keeps the flag, so
//! a refilled buffer follows the same rule.

use core::fmt;

use holm_core::text::SecretText;
use holm_crypto::MasterPassword;
use zeroize::Zeroize;

/// Capacity in bytes for a master password: [`holm_core::strength::MAX_MASTER_CHARS`]
/// characters of up to four UTF-8 bytes each.
pub const MASTER_CAP: usize = 4 * holm_core::strength::MAX_MASTER_CHARS;

/// Capacity in bytes for an item secret (a login password), the core limit
/// [`holm_core::rules::MAX_SECRET_BYTES`].
pub const ITEM_SECRET_CAP: usize = holm_core::rules::MAX_SECRET_BYTES;

/// Capacity in bytes for a multiline custom secret (a private key, say), the core limit
/// [`holm_core::rules::MAX_MULTILINE_SECRET_BYTES`].
pub const MULTILINE_SECRET_CAP: usize = holm_core::rules::MAX_MULTILINE_SECRET_BYTES;

/// A secret being typed: UTF-8 bytes in an allocation that never grows, wiped on
/// [`clear`](SecretInput::clear) and on drop.
///
/// No `Clone`, no `PartialEq` (use [`eq_secret`](SecretInput::eq_secret)), and `Debug`
/// prints only the character count.
pub struct SecretInput {
    /// The secret, always valid UTF-8. `bytes.len() <= cap <= bytes.capacity()`.
    bytes: Vec<u8>,
    /// The most bytes this buffer may hold, fixed when it is made.
    cap: usize,
    /// Whether typed `\n` and `\r` are kept. Fixed when the buffer is made.
    multiline: bool,
    /// Where typing goes in, as a byte offset at the start of a character or at the end.
    /// Only a field that shows its text moves it away from the end.
    caret: usize,
}

impl SecretInput {
    /// An empty single-line buffer that holds up to `cap` bytes. The memory is reserved
    /// here, once. Typing drops every control character, newlines included.
    #[must_use]
    pub fn with_capacity(cap: usize) -> SecretInput {
        SecretInput {
            bytes: Vec::with_capacity(cap),
            cap,
            multiline: false,
            caret: 0,
        }
    }

    /// An empty multiline buffer that holds up to `cap` bytes. Typing keeps `\n` and
    /// `\r` and drops `\0` and every other control character.
    #[must_use]
    pub fn with_multiline_capacity(cap: usize) -> SecretInput {
        SecretInput {
            bytes: Vec::with_capacity(cap),
            cap,
            multiline: true,
            caret: 0,
        }
    }

    /// A buffer of capacity `cap` holding exactly `text`, for editing a stored secret.
    ///
    /// The copy is byte-exact: unlike typed input, nothing is filtered, because a stored
    /// secret may hold characters (such as a tab) that core allows, and saving the edit
    /// must not change it. Returns `None`, and allocates nothing, when `text` is longer
    /// than `cap` bytes; it never truncates.
    #[must_use]
    pub fn from_secret(text: &str, cap: usize) -> Option<SecretInput> {
        if text.len() > cap {
            return None;
        }
        Some(SecretInput::with_capacity(cap).filled_with(text))
    }

    /// A multiline buffer of capacity `cap` holding exactly `text`, for editing a stored
    /// multiline secret. Byte-exact like [`from_secret`](SecretInput::from_secret), and
    /// the result keeps `\n` and `\r` on later typing, so a reload does not change the
    /// rule. Returns `None`, and allocates nothing, when `text` is longer than `cap`.
    #[must_use]
    pub fn from_multiline_secret(text: &str, cap: usize) -> Option<SecretInput> {
        if text.len() > cap {
            return None;
        }
        Some(SecretInput::with_multiline_capacity(cap).filled_with(text))
    }

    /// Copies `text` into this empty buffer. The caller has checked that it fits.
    fn filled_with(mut self, text: &str) -> SecretInput {
        self.bytes.extend_from_slice(text.as_bytes());
        self.caret = self.bytes.len();
        self
    }

    /// Whether typing keeps `c`: never a control character, except `\n` and `\r` in a
    /// multiline buffer.
    fn keeps(&self, c: char) -> bool {
        keeps(c, self.multiline)
    }

    /// Adds `s` at the caret, which is at the end unless it was moved. Control characters
    /// are skipped (a multiline buffer keeps `\n` and `\r`). It stops at the first
    /// character that would take the buffer past its capacity, so it never reallocates.
    /// Each character is encoded straight into the buffer.
    pub fn push_str(&mut self, s: &str) {
        let room = self.cap - self.bytes.len();
        let mut added = 0;
        let mut taken = 0;
        for c in s.chars().filter(|c| self.keeps(*c)) {
            if c.len_utf8() > room - added {
                break;
            }
            added += c.len_utf8();
            taken += 1;
        }
        // Open a gap at the caret, within the capacity, then fill all of it.
        let end = self.bytes.len();
        self.bytes.resize(end + added, 0);
        self.bytes.copy_within(self.caret..end, self.caret + added);
        let multiline = self.multiline;
        for c in s.chars().filter(|c| keeps(*c, multiline)).take(taken) {
            let next = self.caret + c.len_utf8();
            c.encode_utf8(&mut self.bytes[self.caret..next]);
            self.caret = next;
        }
    }

    /// Adds `s` as [`push_str`](SecretInput::push_str) does, but only if all of it fits, and returns whether it did.
    ///
    /// Control characters are skipped, as in [`push_str`](SecretInput::push_str), and do
    /// not count. When the rest would take the buffer past its capacity, nothing is added
    /// and it returns `false`: for a paste, which must never be cut short without the
    /// user knowing.
    #[must_use]
    pub fn try_push_str(&mut self, s: &str) -> bool {
        let needed: usize = s
            .chars()
            .filter(|c| self.keeps(*c))
            .map(char::len_utf8)
            .sum();
        if needed > self.cap - self.bytes.len() {
            return false;
        }
        self.push_str(s);
        true
    }

    /// Removes the character before the caret, if any, and wipes its bytes. The caret is at
    /// the end unless it was moved.
    pub fn pop_char(&mut self) {
        let start = self.before_caret();
        self.remove(start, self.caret);
        self.caret = start;
    }

    /// Removes the character after the caret, if any, and wipes its bytes.
    pub fn delete_char(&mut self) {
        self.remove(self.caret, self.after_caret());
    }

    /// Closes the gap over `from..to` and wipes what is left past the new end.
    fn remove(&mut self, from: usize, to: usize) {
        self.bytes.copy_within(to.., from);
        let end = self.bytes.len() - (to - from);
        self.bytes[end..].zeroize();
        self.bytes.truncate(end);
    }

    /// Where the character before the caret starts, or 0.
    fn before_caret(&self) -> usize {
        // UTF-8 continuation bytes look like 0b10xx_xxxx; a character starts at a byte
        // that is not one.
        self.bytes[..self.caret]
            .iter()
            .rposition(|b| !is_continuation(*b))
            .unwrap_or(0)
    }

    /// Where the character after the caret ends, or the end.
    fn after_caret(&self) -> usize {
        self.bytes
            .iter()
            .enumerate()
            .skip(self.caret + 1)
            .find(|(_, b)| !is_continuation(**b))
            .map_or(self.bytes.len(), |(i, _)| i)
    }

    /// How many characters are before the caret.
    #[must_use]
    pub fn caret(&self) -> usize {
        self.bytes[..self.caret]
            .iter()
            .filter(|b| !is_continuation(**b))
            .count()
    }

    /// Puts the caret after the first `chars` characters, or at the end when there are
    /// fewer.
    pub fn set_caret(&mut self, chars: usize) {
        self.caret = self
            .bytes
            .iter()
            .enumerate()
            .filter(|(_, b)| !is_continuation(**b))
            .nth(chars)
            .map_or(self.bytes.len(), |(i, _)| i);
    }

    /// Puts the caret at the end, where a masked field types.
    pub fn caret_to_end(&mut self) {
        self.caret = self.bytes.len();
    }

    /// The number of characters (Unicode scalar values) held.
    #[must_use]
    pub fn char_count(&self) -> usize {
        self.bytes.iter().filter(|b| !is_continuation(**b)).count()
    }

    /// The secret as text, for painting it while the user holds the eye button.
    ///
    /// Borrowed, never copied here. The caller must paint it and drop it in the same
    /// frame, and must not store it.
    #[must_use]
    #[cfg_attr(
        not(target_os = "macos"),
        allow(dead_code, reason = "the screens that paint it build on macOS only")
    )]
    pub(crate) fn expose_for_paint(&self) -> &str {
        core::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// True when nothing has been typed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Wipes the whole allocation and empties the buffer. The allocation is kept.
    pub fn clear(&mut self) {
        // `Vec<u8>::zeroize` zeroes every byte of the capacity, then sets the length to 0.
        self.bytes.zeroize();
        self.caret = 0;
    }

    /// True when both buffers hold the same secret. Equal lengths are compared without
    /// stopping at the first difference.
    #[must_use]
    pub fn eq_secret(&self, other: &SecretInput) -> bool {
        self.bytes.len() == other.bytes.len()
            && self
                .bytes
                .iter()
                .zip(&other.bytes)
                .fold(0u8, |diff, (a, b)| diff | (a ^ b))
                == 0
    }

    /// A master password holding a copy of the secret; the buffer keeps its contents.
    /// The copy is one allocation of exactly the secret's length, moved into the
    /// [`MasterPassword`] without further copies.
    #[must_use]
    pub fn to_master_password(&self) -> MasterPassword {
        let mut copy = Vec::with_capacity(self.bytes.len());
        copy.extend_from_slice(&self.bytes);
        MasterPassword::new(into_string(copy))
    }

    /// Moves the secret out as a master password, with no copy, and leaves this buffer
    /// empty with a fresh allocation of the same capacity.
    #[must_use]
    pub fn take_master_password(&mut self) -> MasterPassword {
        MasterPassword::new(into_string(self.take_bytes()))
    }

    /// Item text holding a copy of the secret; the buffer keeps its contents. The copy is
    /// one allocation of exactly the secret's length, wiped when it drops.
    #[must_use]
    pub fn to_secret_text(&self) -> SecretText {
        let mut copy = Vec::with_capacity(self.bytes.len());
        copy.extend_from_slice(&self.bytes);
        SecretText::new(into_string(copy))
    }

    /// Moves the secret out as item text, with no copy, and leaves this buffer empty
    /// with a fresh allocation of the same capacity.
    #[must_use]
    pub fn take_secret_text(&mut self) -> SecretText {
        SecretText::new(into_string(self.take_bytes()))
    }

    /// Swaps in a fresh allocation and returns the old one, contents and all.
    fn take_bytes(&mut self) -> Vec<u8> {
        self.caret = 0;
        std::mem::replace(&mut self.bytes, Vec::with_capacity(self.cap))
    }
}

impl Drop for SecretInput {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretInput(<{} chars hidden>)", self.char_count())
    }
}

/// Whether typing keeps `c`: see [`SecretInput::keeps`].
fn keeps(c: char, multiline: bool) -> bool {
    !c.is_control() || (multiline && matches!(c, '\n' | '\r'))
}

/// True for a UTF-8 continuation byte (`0b10xx_xxxx`).
fn is_continuation(byte: u8) -> bool {
    byte & 0b1100_0000 == 0b1000_0000
}

/// Turns `bytes` into a `String` without copying. Only `push_str` and `from_secret` write
/// the bytes, so they are valid UTF-8; if that ever stopped being true, the bytes are wiped and the
/// secret comes back empty rather than panicking.
fn into_string(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            String::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static_assertions::assert_not_impl_any!(SecretInput: Clone, Copy);

    fn filled(text: &str) -> SecretInput {
        let mut buf = SecretInput::with_capacity(MASTER_CAP);
        buf.push_str(text);
        buf
    }

    #[test]
    fn push_pop_utf8() {
        let mut buf = filled("aé€😀");
        assert_eq!(buf.char_count(), 4);
        assert_eq!(buf.bytes, "aé€😀".as_bytes());
        buf.pop_char();
        buf.pop_char();
        assert_eq!(buf.char_count(), 2);
        assert_eq!(buf.bytes, "aé".as_bytes());
        buf.pop_char();
        buf.pop_char();
        assert!(buf.is_empty());
        // Popping an empty buffer is a no-op.
        buf.pop_char();
        assert!(buf.is_empty());
    }

    #[test]
    fn edits_at_the_caret() {
        let mut buf = filled("aé€😀");
        let ptr = buf.bytes.as_ptr();
        assert_eq!(buf.caret(), 4);
        buf.set_caret(2);
        buf.push_str("xñ");
        assert_eq!(buf.expose_for_paint(), "aéxñ€😀");
        assert_eq!(buf.caret(), 4);
        buf.delete_char();
        assert_eq!(buf.expose_for_paint(), "aéxñ😀");
        buf.pop_char();
        buf.pop_char();
        assert_eq!(buf.expose_for_paint(), "aé😀");
        assert_eq!(buf.caret(), 2);
        // Nothing before the start, nothing after the end.
        buf.set_caret(0);
        buf.pop_char();
        assert_eq!(buf.char_count(), 3);
        buf.set_caret(99);
        assert_eq!(buf.caret(), 3);
        buf.delete_char();
        assert_eq!(buf.char_count(), 3);
        assert_eq!(buf.bytes.as_ptr(), ptr, "no reallocation");
        // An emptied buffer starts over.
        buf.clear();
        assert_eq!(buf.caret(), 0);
        buf.push_str("b");
        assert_eq!(buf.expose_for_paint(), "b");

        // A full buffer takes nothing in the middle and keeps its text whole.
        let mut full = SecretInput::from_secret("EXAMPLE", 8).expect("fits");
        full.set_caret(3);
        assert!(!full.try_push_str("é"));
        full.push_str("yé");
        assert_eq!(full.expose_for_paint(), "EXAyMPLE");
    }

    #[test]
    fn never_reallocates() {
        let cap = 8;
        let mut buf = SecretInput::with_capacity(cap);
        let ptr = buf.bytes.as_ptr();
        let capacity = buf.bytes.capacity();
        assert!(capacity >= cap);
        buf.push_str("abcdefg");
        // "é" is two bytes and would make 9: refused, and so is everything after it.
        buf.push_str("éh");
        assert_eq!(buf.bytes, b"abcdefg");
        buf.push_str("h");
        assert_eq!(buf.bytes, b"abcdefgh");
        buf.push_str("i");
        assert_eq!(buf.bytes.len(), cap);
        assert_eq!(buf.bytes.as_ptr(), ptr);
        assert_eq!(buf.bytes.capacity(), capacity);
    }

    #[test]
    fn try_push_str_is_all_or_nothing() {
        let mut buf = SecretInput::with_capacity(8);
        let ptr = buf.bytes.as_ptr();
        assert!(buf.try_push_str("abc"));
        // "défgh" is 6 bytes and only 5 are left: refused whole, not cut.
        assert!(!buf.try_push_str("défgh"));
        assert_eq!(buf.bytes, b"abc");
        // Control characters do not count toward the fit.
        assert!(buf.try_push_str("de\r\nf\tgh"));
        assert_eq!(buf.bytes, b"abcdefgh");
        assert!(!buf.try_push_str("i"));
        assert!(buf.try_push_str("\n"), "nothing to add always fits");
        assert_eq!(buf.bytes.as_ptr(), ptr, "no reallocation");
    }

    #[test]
    fn controls_skipped() {
        let buf = filled("a\tb\nc\r\u{7f}d\u{0}e\u{85}f");
        assert_eq!(buf.bytes, b"abcdef");
        assert_eq!(buf.char_count(), 6);
    }

    #[test]
    fn debug_redacted() {
        let buf = filled("EXAMPLE-pw");
        let shown = format!("{buf:?}");
        assert!(!shown.contains("EXAMPLE"));
        assert!(!shown.contains("69"), "no byte values: {shown}");
        assert_eq!(shown, "SecretInput(<10 chars hidden>)");
    }

    #[test]
    fn buffer_wiped_after_take() {
        let mut buf = filled("EXAMPLE-master-pw");
        let capacity = buf.bytes.capacity();
        let password = buf.take_master_password();
        assert!(buf.is_empty());
        assert_eq!(buf.bytes.capacity(), capacity);
        assert_eq!(buf.cap, MASTER_CAP);
        assert_eq!(password.to_kdf_bytes().expose(), b"EXAMPLE-master-pw");
        // The buffer still works after the take.
        buf.push_str("x");
        assert_eq!(buf.char_count(), 1);
    }

    #[test]
    fn take_secret_text_moves_the_text() {
        let mut buf =
            SecretInput::from_secret("EXAMPLE-secret", ITEM_SECRET_CAP).expect("fits the cap");
        let text = buf.take_secret_text();
        assert_eq!(text.expose(), "EXAMPLE-secret");
        assert!(buf.is_empty());
        assert_eq!(buf.cap, ITEM_SECRET_CAP);
    }

    #[test]
    fn to_master_password_copies_and_keeps_the_buffer() {
        let buf = filled("EXAMPLE-pw");
        let password = buf.to_master_password();
        assert_eq!(password.to_kdf_bytes().expose(), b"EXAMPLE-pw");
        assert_eq!(buf.char_count(), 10);
    }

    #[test]
    fn eq_secret_works() {
        let a = filled("EXAMPLE-pw");
        let b = filled("EXAMPLE-pw");
        let c = filled("EXAMPLE-px");
        let d = filled("EXAMPLE-p");
        assert!(a.eq_secret(&b));
        assert!(!a.eq_secret(&c));
        assert!(!a.eq_secret(&d));
        assert!(filled("").eq_secret(&filled("")));
    }

    #[test]
    fn clear_empties_and_keeps_the_allocation() {
        let mut buf = filled("EXAMPLE-pw");
        let ptr = buf.bytes.as_ptr();
        let capacity = buf.bytes.capacity();
        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.bytes.as_ptr(), ptr);
        assert_eq!(buf.bytes.capacity(), capacity);
    }

    #[test]
    fn from_secret_round_trips_byte_exact() {
        // Core allows a tab (and other controls except NUL, CR and LF) in item secrets,
        // so a stored secret must come back unchanged after an edit with no typing.
        for stored in ["EXAMPLE\tpw", "EXAMPLE\u{7f}\u{85}pw", "EXAMPLE-é€😀"] {
            let mut buf = SecretInput::from_secret(stored, ITEM_SECRET_CAP).expect("fits");
            assert_eq!(buf.bytes, stored.as_bytes());
            assert_eq!(buf.cap, ITEM_SECRET_CAP);
            assert_eq!(buf.take_secret_text().expose(), stored);
        }
        // Exactly at the cap is accepted.
        let buf = SecretInput::from_secret("EXAM", 4).expect("fits exactly");
        assert_eq!(buf.bytes, b"EXAM");
    }

    #[test]
    fn from_secret_over_cap_is_refused() {
        assert!(SecretInput::from_secret("EXAMPLE", 4).is_none());
        // A multi-byte character that would cross the cap is refused, not cut.
        assert!(SecretInput::from_secret("EXAé", 4).is_none());
        let too_long = "x".repeat(ITEM_SECRET_CAP + 1);
        assert!(SecretInput::from_secret(&too_long, ITEM_SECRET_CAP).is_none());
    }

    #[test]
    fn caps_match_core_limits() {
        assert_eq!(MASTER_CAP, 4 * holm_core::strength::MAX_MASTER_CHARS);
        assert_eq!(ITEM_SECRET_CAP, holm_core::rules::MAX_SECRET_BYTES);
        assert_eq!(
            MULTILINE_SECRET_CAP,
            holm_core::rules::MAX_MULTILINE_SECRET_BYTES
        );
    }

    #[test]
    fn multiline_keeps_newlines() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nEXAMPLE\n";
        let mut buf = SecretInput::with_multiline_capacity(MULTILINE_SECRET_CAP);
        let ptr = buf.bytes.as_ptr();
        assert!(buf.try_push_str(pem));
        assert_eq!(buf.bytes, pem.as_bytes());
        // CR and LF stay; NUL, tab, DEL and NEL are dropped.
        buf.push_str("a\r\nb\0c\td\u{7f}e\u{85}f");
        let expected = format!("{pem}a\r\nbcdef");
        assert_eq!(buf.expose_for_paint(), expected);
        assert_eq!(buf.bytes.as_ptr(), ptr, "no reallocation");

        // The take hands the text over whole, and the buffer stays multiline.
        let text = buf.take_secret_text();
        assert_eq!(text.expose(), expected);
        assert!(buf.is_empty());
        assert!(buf.multiline);
        buf.push_str("\n");
        assert_eq!(buf.bytes, b"\n");
        buf.clear();
        assert!(buf.multiline);

        // A single-line buffer still drops newlines.
        let mut line = SecretInput::with_capacity(ITEM_SECRET_CAP);
        line.push_str(pem);
        assert_eq!(
            line.expose_for_paint(),
            "-----BEGIN OPENSSH PRIVATE KEY-----EXAMPLE"
        );

        // A reload keeps the rule of the buffer it came from.
        let mut reloaded =
            SecretInput::from_multiline_secret(pem, MULTILINE_SECRET_CAP).expect("fits");
        assert!(reloaded.multiline);
        reloaded.push_str("x\n");
        assert_eq!(reloaded.expose_for_paint(), format!("{pem}x\n"));
        let single = SecretInput::from_secret("EXAMPLE", ITEM_SECRET_CAP).expect("fits");
        assert!(!single.multiline);
        assert!(SecretInput::from_multiline_secret(pem, 4).is_none());
    }
}
