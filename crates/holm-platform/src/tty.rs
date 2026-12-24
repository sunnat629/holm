//! The terminal prompt for holm-cli: one line read from the controlling terminal,
//! with or without echo.
//!
//! Input comes only from `/dev/tty` (on Windows, the attached console), never from the
//! process's standard input, so a password can't arrive through a pipe or a redirected
//! file. If the process has no terminal, every function here returns
//! [`TtyError::NoTerminal`].
//!
//! While a prompt is open the terminal is in a raw mode: no echo, no line editing
//! by the kernel, and no signal keys. The small line editor in this module handles
//! Backspace, Ctrl-U, Ctrl-C and Ctrl-D itself, so Ctrl-C arrives as a byte, not as a
//! signal, and the prompt always has the chance to put the terminal back. Ctrl-C is
//! [`TtyError::Cancelled`]; Ctrl-D on an empty line and a closed terminal are
//! [`TtyError::EndOfInput`], so a caller can tell a cancel from input that has ended.
//! A guard restores the saved mode when it drops: on a normal return, on an error,
//! and while a panic unwinds. A process killed from outside (for example `kill -9`, or a
//! `SIGINT` sent by another program) never runs the guard, so the terminal keeps
//! echo off until `stty sane` or a new terminal (`docs/CRYPTO.md`).
//!
//! The typed bytes go into a buffer allocated once, at the caller's limit, and wiped
//! on every exit path. Nothing here formats the input or puts it in an error.
//!
//! The line editor and the read loop are the same on every system. Only opening the
//! terminal, its raw mode and one read differ: termios here for Unix, and
//! `win32::console` for Windows.

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Write};
use std::time::Instant;

use zeroize::{Zeroize, Zeroizing};

/// Why a terminal read gave no line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TtyError {
    /// There is no controlling terminal (`/dev/tty` could not be opened, or it is not
    /// a terminal).
    NoTerminal,
    /// The user pressed Ctrl-C.
    Cancelled,
    /// The input ended: Ctrl-D on an empty line, or the terminal closed (a read gave
    /// no bytes).
    EndOfInput,
    /// The input was longer than the limit. Nothing typed is kept.
    TooLong,
    /// The input was not valid UTF-8. Nothing typed is kept.
    NotUtf8,
    /// Any other terminal error, by its kind.
    Io(ErrorKind),
}

/// How [`read_line`] reads one line.
#[derive(Clone, Copy)]
pub struct LineOpts<'a> {
    /// Show what is typed. Off for passwords.
    pub echo: bool,
    /// The most bytes the line may hold. One more byte is [`TtyError::TooLong`].
    pub max_bytes: usize,
    /// Give up at this time and return `Ok(None)`. `None` waits for ever.
    pub deadline: Option<Instant>,
    /// Asked about every 0.1 s while waiting; when it returns true the read stops, the
    /// typed bytes are wiped, and [`read_line`] returns `Ok(None)` (the shell uses it
    /// to lock after the computer slept). A partial line is never handed back.
    pub interrupt: Option<&'a dyn Fn() -> bool>,
}

impl std::fmt::Debug for LineOpts<'_> {
    /// A closure has no `Debug`; this shows only whether one is set.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineOpts")
            .field("echo", &self.echo)
            .field("max_bytes", &self.max_bytes)
            .field("deadline", &self.deadline)
            .field("interrupt", &self.interrupt.is_some())
            .finish()
    }
}

/// How [`edit`] stopped without an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EditEnd {
    /// Enter (CR or LF) ended the line.
    Enter,
    /// The input ran out before Enter.
    Eof,
}

/// The state of an escape sequence the editor is skipping.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Escape {
    /// Not in a sequence.
    None,
    /// After ESC.
    Start,
    /// After `ESC [` (CSI): parameter and intermediate bytes until a final byte.
    Csi,
    /// After `ESC O` (SS3): one more byte ends it.
    Ss3,
}

/// The line editor. Reads `bytes` into `buf` until Enter, the end of the input or an
/// error, and echoes accepted bytes to `echo_out` only when `opts.echo` is on.
///
/// - CR or LF ends the line ([`EditEnd::Enter`]).
/// - DEL or BS removes the last character (every byte of it).
/// - Ctrl-U clears the line.
/// - Ctrl-C is [`TtyError::Cancelled`]. Ctrl-D on an empty line is
///   [`TtyError::EndOfInput`]; on a line with text it is ignored.
/// - An escape sequence (arrow keys and the like) is skipped. Every other control
///   byte is ignored.
/// - A byte past `opts.max_bytes`, or past the buffer's capacity, is
///   [`TtyError::TooLong`], so the buffer never reallocates (a reallocation would
///   leave a copy of the input in freed memory).
///
/// Every error wipes `buf`. Removed bytes are zeroed before the length shrinks.
pub(crate) fn edit(
    bytes: &mut dyn Iterator<Item = u8>,
    buf: &mut Zeroizing<Vec<u8>>,
    opts: &LineOpts<'_>,
    echo_out: &mut dyn Write,
) -> Result<EditEnd, TtyError> {
    let limit = opts.max_bytes.min(buf.capacity());
    let mut escape = Escape::None;
    for byte in bytes {
        match escape {
            Escape::None => {}
            Escape::Start => {
                escape = match byte {
                    b'[' => Escape::Csi,
                    b'O' => Escape::Ss3,
                    _ => Escape::None,
                };
                // ESC then a printable key (Alt+key) drops both; ESC then a control
                // byte drops only the ESC, and the byte is handled below.
                if byte >= 0x20 {
                    continue;
                }
            }
            Escape::Csi => match byte {
                0x20..=0x3f => continue,
                0x40..=0x7e => {
                    escape = Escape::None;
                    continue;
                }
                // Not part of a CSI sequence: stop skipping and handle it.
                _ => escape = Escape::None,
            },
            Escape::Ss3 => {
                escape = Escape::None;
                if byte >= 0x20 {
                    continue;
                }
            }
        }
        match byte {
            b'\r' | b'\n' => return Ok(EditEnd::Enter),
            0x7f | 0x08 => {
                if erase_last_char(buf) && opts.echo {
                    echo(echo_out, b"\x08 \x08", buf)?;
                }
            }
            0x15 => {
                let chars = char_count(buf);
                buf.zeroize();
                if opts.echo {
                    for _ in 0..chars {
                        echo(echo_out, b"\x08 \x08", buf)?;
                    }
                }
            }
            0x03 => {
                buf.zeroize();
                return Err(TtyError::Cancelled);
            }
            0x04 => {
                if buf.is_empty() {
                    return Err(TtyError::EndOfInput);
                }
            }
            0x1b => escape = Escape::Start,
            0x00..=0x1f => {}
            _ => {
                if buf.len() >= limit {
                    buf.zeroize();
                    return Err(TtyError::TooLong);
                }
                buf.push(byte);
                if opts.echo {
                    echo(echo_out, &[byte], buf)?;
                }
            }
        }
    }
    Ok(EditEnd::Eof)
}

/// Writes `what` to `out`; on failure wipes `buf` and returns the error's kind.
fn echo(out: &mut dyn Write, what: &[u8], buf: &mut Zeroizing<Vec<u8>>) -> Result<(), TtyError> {
    out.write_all(what).and_then(|()| out.flush()).map_err(|e| {
        buf.zeroize();
        TtyError::Io(e.kind())
    })
}

/// Removes the last UTF-8 character (its continuation bytes and its lead byte),
/// zeroing them first. Returns false if `buf` was empty.
fn erase_last_char(buf: &mut Zeroizing<Vec<u8>>) -> bool {
    let Some(mut start) = buf.len().checked_sub(1) else {
        return false;
    };
    while start > 0 && is_continuation(buf[start]) {
        start -= 1;
    }
    buf[start..].zeroize();
    buf.truncate(start);
    true
}

/// The number of characters (lead bytes) in `buf`, for erasing the echo.
fn char_count(buf: &[u8]) -> usize {
    buf.iter().filter(|b| !is_continuation(**b)).count()
}

/// True for a UTF-8 continuation byte (`10xxxxxx`).
fn is_continuation(byte: u8) -> bool {
    byte & 0xc0 == 0x80
}

/// Reads one line from the terminal after writing `prompt` to it.
///
/// Returns `Ok(Some(line))` when Enter ends the line, and `Ok(None)` when
/// `opts.deadline` passes first or `opts.interrupt` returns true first; either way the
/// typed bytes are wiped. The line is checked for UTF-8 after Enter.
///
/// # Errors
/// [`TtyError::NoTerminal`] without a controlling terminal; [`TtyError::Cancelled`]
/// for Ctrl-C; [`TtyError::EndOfInput`] for Ctrl-D on an empty line or a closed
/// terminal; [`TtyError::TooLong`];
/// [`TtyError::NotUtf8`]; and [`TtyError::Io`] for any other terminal error.
pub fn read_line(prompt: &str, opts: LineOpts<'_>) -> Result<Option<Zeroizing<String>>, TtyError> {
    prompt::read_line(prompt, opts)
}

/// Waits until `until` for Enter or Ctrl-C on the terminal. Returns true if one of
/// them came first, false if the time ran out or `interrupt` returned true first.
/// Other keys are read and dropped.
///
/// # Errors
/// [`TtyError::NoTerminal`] or [`TtyError::Io`].
pub fn wait_for_key(
    until: Instant,
    interrupt: Option<&dyn Fn() -> bool>,
) -> Result<bool, TtyError> {
    prompt::wait_for_key(until, interrupt)
}

/// Turns the UTF-16 units of the Windows console's key events into the UTF-8 bytes that
/// [`edit`] reads. A character outside the basic plane comes as two units, in two events.
#[cfg(any(windows, test))]
#[derive(Default)]
pub(crate) struct Utf16Keys {
    /// The first unit of a pair, waiting for the second.
    high: Option<u16>,
    /// Bytes in the order they were typed. The first `taken` were handed out and wiped.
    ready: Zeroizing<Vec<u8>>,
    taken: usize,
}

#[cfg(any(windows, test))]
impl Utf16Keys {
    /// Adds one unit. Zero (a key with no text, such as an arrow) and Escape are dropped:
    /// Windows sends no escape sequences here, so a lone Escape must not swallow the next
    /// key. Half a pair becomes a byte that is never valid UTF-8, so the line is refused
    /// instead of changed.
    pub(crate) fn push(&mut self, unit: u16) {
        if matches!(unit, 0 | 0x1b) {
            return;
        }
        let pair = [self.high.take().unwrap_or(0), unit];
        let units = if pair[0] == 0 { &pair[1..] } else { &pair[..] };
        match char::decode_utf16(units.iter().copied()).next() {
            Some(Ok(c)) => {
                let mut utf8 = Zeroizing::new([0_u8; 4]);
                self.ready
                    .extend_from_slice(c.encode_utf8(&mut *utf8).as_bytes());
            }
            Some(Err(_)) if units.len() == 1 && (0xd800..0xdc00).contains(&unit) => {
                self.high = Some(unit);
            }
            _ => self.ready.push(0xff),
        }
    }

    /// The next byte, oldest first. Its place in the queue is wiped.
    pub(crate) fn pop(&mut self) -> Option<u8> {
        let Some(slot) = self.ready.get_mut(self.taken) else {
            self.ready.clear();
            self.taken = 0;
            return None;
        };
        self.taken += 1;
        let byte = *slot;
        slot.zeroize();
        Some(byte)
    }
}

#[cfg(unix)]
mod unix {
    //! The `/dev/tty` side: open, and raw mode with a restoring guard.

    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};

    use rustix::io::Errno;
    use rustix::termios::{
        LocalModes, OptionalActions, QueueSelector, SpecialCodeIndex, Termios, tcflush, tcgetattr,
        tcsetattr,
    };

    use super::TtyError;

    /// The controlling terminal's device.
    const TTY_PATH: &str = "/dev/tty";

    /// The controlling terminal.
    pub(super) struct Tty {
        file: File,
        polling: bool,
    }

    /// Puts the saved terminal mode back when it drops, after discarding unread input
    /// if `flush_input` is set.
    pub(super) struct ModeGuard<'a> {
        tty: &'a File,
        saved: Termios,
        pub(super) flush_input: bool,
    }

    impl Drop for ModeGuard<'_> {
        fn drop(&mut self) {
            // Errors are dropped on purpose: there is nothing better to do while
            // returning or unwinding, and the restore is still tried.
            if self.flush_input {
                let _ = tcflush(self.tty, QueueSelector::IFlush);
            }
            let _ = tcsetattr(self.tty, OptionalActions::Now, &self.saved);
        }
    }

    fn errno(e: Errno) -> TtyError {
        if e == Errno::NOTTY {
            TtyError::NoTerminal
        } else {
            TtyError::Io(io::Error::from(e).kind())
        }
    }

    impl Tty {
        /// Opens the controlling terminal for reading and writing. When `polling`, a read
        /// gives up after 0.1 s with zero bytes, once [`Tty::raw_mode`] is on.
        pub(super) fn open(polling: bool) -> Result<Tty, TtyError> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(TTY_PATH)
                .map(|file| Tty { file, polling })
                .map_err(|_| TtyError::NoTerminal)
        }

        /// Saves the mode, installs the guard, then switches to raw mode: no echo, no
        /// canonical line editing, no signal keys, no extended input processing. When
        /// polling, reads wake every 0.1 s (`VMIN = 0`, `VTIME = 1`); otherwise a read
        /// blocks for a byte (`VMIN = 1`, `VTIME = 0`), so a read of zero bytes means the
        /// terminal closed.
        pub(super) fn raw_mode(&self) -> Result<ModeGuard<'_>, TtyError> {
            let saved = tcgetattr(&self.file).map_err(errno)?;
            let mut raw = saved.clone();
            let guard = ModeGuard {
                tty: &self.file,
                saved,
                flush_input: false,
            };
            raw.local_modes.remove(
                LocalModes::ECHO
                    | LocalModes::ECHONL
                    | LocalModes::ICANON
                    | LocalModes::ISIG
                    | LocalModes::IEXTEN,
            );
            let (vmin, vtime) = if self.polling { (0, 1) } else { (1, 0) };
            raw.special_codes[SpecialCodeIndex::VMIN] = vmin;
            raw.special_codes[SpecialCodeIndex::VTIME] = vtime;
            // `Flush` (TCSAFLUSH), not `Now`: input typed before the prompt appeared
            // (typeahead) is discarded when raw mode starts. That input was typed while
            // the terminal still echoed, so it was shown in the clear; with `Now` it
            // stayed queued and the first read took it as the start of the password.
            // Discarding it means a secret is only ever what was typed after the no-echo
            // prompt. Output already written is still sent first. No headless test:
            // proving this needs a pseudo-terminal, which std can't open and rustix opens
            // only behind a feature Holm doesn't enable; `manual_typeahead_is_discarded`
            // checks it by hand.
            tcsetattr(&self.file, OptionalActions::Flush, &raw).map_err(errno)?;
            Ok(guard)
        }
    }

    impl Read for &Tty {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            (&self.file).read(out)
        }
    }

    impl Write for &Tty {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            (&self.file).write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            (&self.file).flush()
        }
    }
}

mod prompt {
    //! The read loop: one byte at a time, with a deadline and an interrupt.

    use std::io::{ErrorKind, Read, Write};
    use std::mem;
    use std::time::Instant;

    use zeroize::{Zeroize, Zeroizing};

    #[cfg(unix)]
    use super::unix::Tty;
    use super::{EditEnd, LineOpts, TtyError, edit};
    #[cfg(windows)]
    use crate::win32::console::Tty;

    /// Why [`TtyBytes`] stopped yielding bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Stop {
        Closed,
        Deadline,
        Interrupted,
        Io(ErrorKind),
    }

    /// The terminal's input as an iterator of bytes, one `read` per byte.
    struct TtyBytes<'o, R, C> {
        reader: R,
        /// Measures read time as well as the deadline; tests use a fake clock.
        now: C,
        /// Polls normally return zero bytes after 0.1 s.
        polling: bool,
        fast_zero_reads: u8,
        deadline: Option<Instant>,
        interrupt: Option<&'o dyn Fn() -> bool>,
        stop: Option<Stop>,
    }

    impl<R: Read, C: FnMut() -> Instant> Iterator for TtyBytes<'_, R, C> {
        type Item = u8;

        fn next(&mut self) -> Option<u8> {
            if self.stop.is_some() {
                return None;
            }
            loop {
                if self.interrupt.is_some_and(|interrupt| interrupt()) {
                    self.stop = Some(Stop::Interrupted);
                    return None;
                }
                let started = (self.now)();
                if let Some(deadline) = self.deadline
                    && started >= deadline
                {
                    self.stop = Some(Stop::Deadline);
                    return None;
                }
                let mut one = [0_u8; 1];
                match self.reader.read(&mut one) {
                    Ok(1) => {
                        self.fast_zero_reads = 0;
                        let byte = one[0];
                        one.zeroize();
                        return Some(byte);
                    }
                    Ok(0) if self.polling => {
                        // Three reads under half a VTIME slice mean a hangup.
                        // A normal timeout resets the count and keeps polling.
                        if (self.now)().saturating_duration_since(started)
                            < std::time::Duration::from_millis(50)
                        {
                            self.fast_zero_reads += 1;
                            if self.fast_zero_reads == 3 {
                                self.stop = Some(Stop::Closed);
                                return None;
                            }
                        } else {
                            self.fast_zero_reads = 0;
                        }
                    }
                    Ok(_) => {
                        self.stop = Some(Stop::Closed);
                        return None;
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {
                        self.fast_zero_reads = 0;
                    }
                    Err(e) => {
                        self.stop = Some(Stop::Io(e.kind()));
                        return None;
                    }
                }
            }
        }
    }

    /// Whether a read with these options puts the terminal in polling mode.
    fn polling(opts: &LineOpts<'_>) -> bool {
        opts.deadline.is_some() || opts.interrupt.is_some()
    }

    pub(super) fn read_line(
        prompt: &str,
        opts: LineOpts<'_>,
    ) -> Result<Option<Zeroizing<String>>, TtyError> {
        let tty = Tty::open(polling(&opts))?;
        let mut guard = tty.raw_mode()?;
        let mut out = &tty;
        out.write_all(prompt.as_bytes())
            .and_then(|()| out.flush())
            .map_err(|e| TtyError::Io(e.kind()))?;
        let (line, flush_input) = read_edited(&tty, &mut out, &opts);
        guard.flush_input = flush_input;
        drop(guard);
        line
    }

    /// Edits one line from `reader`, echoing to `out`. Returns the line (or why there is
    /// none) and whether unread input should be discarded. Every path but Enter wipes
    /// the typed bytes.
    fn read_edited<R: Read>(
        reader: R,
        out: &mut dyn Write,
        opts: &LineOpts<'_>,
    ) -> (Result<Option<Zeroizing<String>>, TtyError>, bool) {
        read_edited_with_clock(reader, out, opts, Instant::now)
    }

    /// The read loop with a clock seam for timed zero-byte reads.
    fn read_edited_with_clock<R: Read, C: FnMut() -> Instant>(
        reader: R,
        out: &mut dyn Write,
        opts: &LineOpts<'_>,
        now: C,
    ) -> (Result<Option<Zeroizing<String>>, TtyError>, bool) {
        let mut buf = Zeroizing::new(Vec::with_capacity(opts.max_bytes));
        let mut bytes = TtyBytes {
            reader,
            now,
            polling: polling(opts),
            fast_zero_reads: 0,
            deadline: opts.deadline,
            interrupt: opts.interrupt,
            stop: None,
        };
        let ended = edit(&mut bytes, &mut buf, opts, out);
        // The cursor is still on the prompt line; move it down. A failure here does not
        // change the result.
        let _ = out.write_all(b"\n");
        match ended {
            Ok(EditEnd::Enter) => {}
            Ok(EditEnd::Eof) => {
                buf.zeroize();
                return match bytes.stop {
                    Some(Stop::Deadline) => (Ok(None), false),
                    // The caller locks next; drop anything typed after the interrupt too.
                    Some(Stop::Interrupted) => (Ok(None), true),
                    Some(Stop::Io(kind)) => (Err(TtyError::Io(kind)), false),
                    Some(Stop::Closed) | None => (Err(TtyError::EndOfInput), false),
                };
            }
            Err(e) => {
                let flush = matches!(
                    e,
                    TtyError::TooLong | TtyError::Cancelled | TtyError::EndOfInput
                );
                return (Err(e), flush);
            }
        }
        // Move the bytes out without a copy; `buf` keeps an empty vector.
        let line = match String::from_utf8(mem::take(&mut *buf)) {
            Ok(line) => Ok(Some(Zeroizing::new(line))),
            Err(e) => {
                let mut bytes = e.into_bytes();
                bytes.zeroize();
                Err(TtyError::NotUtf8)
            }
        };
        (line, false)
    }

    pub(super) fn wait_for_key(
        until: Instant,
        interrupt: Option<&dyn Fn() -> bool>,
    ) -> Result<bool, TtyError> {
        let tty = Tty::open(true)?;
        let _guard = tty.raw_mode()?;
        let mut bytes = TtyBytes {
            reader: &tty,
            now: Instant::now,
            polling: true,
            fast_zero_reads: 0,
            deadline: Some(until),
            interrupt,
            stop: None,
        };
        let pressed = bytes.any(|b| matches!(b, b'\r' | b'\n' | 0x03));
        if let Some(Stop::Io(kind)) = bytes.stop {
            return Err(TtyError::Io(kind));
        }
        Ok(pressed)
    }

    #[cfg(test)]
    mod tests {
        use std::cell::Cell;
        use std::io::Read;
        use std::time::{Duration, Instant};

        use super::{LineOpts, Stop, TtyBytes, read_edited, read_edited_with_clock};
        use crate::tty::TtyError;

        /// After this many reads of zero bytes in a row, a test is stuck in a loop
        /// that never stops: panic rather than hang.
        const MAX_EMPTY_READS: u32 = 1000;

        /// Yields its bytes one at a time, then reads of zero bytes (a terminal in
        /// polling mode that nobody types into), up to [`MAX_EMPTY_READS`] in a row.
        struct Typed {
            bytes: Vec<u8>,
            empty_reads: u32,
        }

        impl Typed {
            fn new(bytes: &[u8]) -> Typed {
                Typed {
                    bytes: bytes.to_vec(),
                    empty_reads: 0,
                }
            }
        }

        impl Read for Typed {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if self.bytes.is_empty() || out.is_empty() {
                    self.empty_reads += 1;
                    assert!(
                        self.empty_reads < MAX_EMPTY_READS,
                        "the read loop never stopped"
                    );
                    return Ok(0);
                }
                self.empty_reads = 0;
                out[0] = self.bytes.remove(0);
                Ok(1)
            }
        }

        /// An interrupt that fires on its `n`th question.
        fn after(n: u32, asked: &Cell<u32>) -> impl Fn() -> bool + '_ {
            move || {
                asked.set(asked.get() + 1);
                asked.get() >= n
            }
        }

        fn opts<'a>(interrupt: &'a dyn Fn() -> bool) -> LineOpts<'a> {
            LineOpts {
                echo: false,
                max_bytes: 64,
                deadline: None,
                interrupt: Some(interrupt),
            }
        }

        #[test]
        fn interrupt_wipes_partial_line_and_returns_none() {
            let asked = Cell::new(0);
            // "abc" is typed (three questions, three bytes), then the fourth question
            // fires while the reader polls with nothing typed.
            let interrupt = after(4, &asked);
            let mut out = Vec::new();
            let (line, flush) = read_edited(Typed::new(b"abc"), &mut out, &opts(&interrupt));
            assert!(matches!(line, Ok(None)));
            assert!(flush, "input typed after the interrupt is discarded");
            // Echo was off: only the final newline was written, never the bytes.
            assert_eq!(out, b"\n");
        }

        #[test]
        fn polling_zero_read_is_not_end_of_input() {
            // Many empty polls, then Enter: the line still arrives.
            let interrupt = || false;
            let now = Cell::new(Instant::now());
            struct Slow<'a>(u32, &'a Cell<Instant>);
            impl Read for Slow<'_> {
                fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                    self.0 += 1;
                    self.1.set(self.1.get() + Duration::from_millis(100));
                    match self.0 {
                        1..=20 => Ok(0),
                        21 => {
                            out[0] = b'x';
                            Ok(1)
                        }
                        _ => {
                            out[0] = b'\r';
                            Ok(1)
                        }
                    }
                }
            }
            let mut out = Vec::new();
            let (line, _) =
                read_edited_with_clock(Slow(0, &now), &mut out, &opts(&interrupt), || now.get());
            assert_eq!(line.unwrap().unwrap().as_str(), "x");
        }

        #[test]
        fn fast_zero_reads_close_polling_input() {
            let now = Instant::now();
            let mut bytes = TtyBytes {
                reader: Typed::new(b""),
                now: || now,
                polling: true,
                fast_zero_reads: 0,
                deadline: Some(now + Duration::from_secs(60)),
                interrupt: None,
                stop: None,
            };
            assert_eq!(bytes.next(), None);
            assert_eq!(bytes.stop, Some(Stop::Closed));
            assert_eq!(bytes.reader.empty_reads, 3);
            assert_eq!(bytes.next(), None);
            assert_eq!(bytes.reader.empty_reads, 3);
        }

        #[test]
        fn zero_byte_read_is_end_of_input() {
            let now = Instant::now();
            let options = LineOpts {
                echo: false,
                max_bytes: 64,
                deadline: Some(now + Duration::from_secs(60)),
                interrupt: None,
            };
            let mut out = Vec::new();
            let (line, _) =
                read_edited_with_clock(Typed::new(b"partial"), &mut out, &options, || now);
            assert_eq!(line.unwrap_err(), TtyError::EndOfInput);
            assert_eq!(out, b"\n");
        }

        #[test]
        fn fast_zero_reads_must_be_consecutive() {
            struct Polls<'a> {
                now: &'a Cell<Instant>,
                reads: usize,
            }

            impl Read for Polls<'_> {
                fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                    self.reads += 1;
                    match self.reads {
                        3 => {
                            // Exactly 50 ms is not a fast zero read.
                            self.now.set(self.now.get() + Duration::from_millis(50));
                            Ok(0)
                        }
                        6 => {
                            out[0] = b'x';
                            Ok(1)
                        }
                        9 => Err(std::io::ErrorKind::Interrupted.into()),
                        1 | 2 | 4 | 5 | 7 | 8 | 10..=12 => Ok(0),
                        _ => panic!("the read loop never stopped"),
                    }
                }
            }

            let now = Cell::new(Instant::now());
            let mut bytes = TtyBytes {
                reader: Polls {
                    now: &now,
                    reads: 0,
                },
                now: || now.get(),
                polling: true,
                fast_zero_reads: 0,
                deadline: Some(now.get() + Duration::from_secs(60)),
                interrupt: None,
                stop: None,
            };
            assert_eq!(bytes.next(), Some(b'x'));
            assert_eq!(bytes.next(), None);
            assert_eq!(bytes.stop, Some(Stop::Closed));
            assert_eq!(bytes.reader.reads, 12);
        }

        #[test]
        fn blocking_zero_read_is_end_of_input() {
            let o = LineOpts {
                echo: false,
                max_bytes: 64,
                deadline: None,
                interrupt: None,
            };
            let mut out = Vec::new();
            let (line, _) = read_edited(Typed::new(b""), &mut out, &o);
            assert_eq!(line.unwrap_err(), TtyError::EndOfInput);
            let mut bytes = TtyBytes {
                reader: Typed::new(b""),
                now: Instant::now,
                polling: false,
                fast_zero_reads: 0,
                deadline: None,
                interrupt: None,
                stop: None,
            };
            assert_eq!(bytes.next(), None);
            assert_eq!(bytes.stop, Some(Stop::Closed));
            assert_eq!(bytes.reader.empty_reads, 1);
        }

        #[test]
        fn interrupt_wins_over_a_passed_deadline() {
            let fired = || true;
            let mut bytes = TtyBytes {
                reader: Typed::new(b"a"),
                now: Instant::now,
                polling: true,
                fast_zero_reads: 0,
                deadline: Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap()),
                interrupt: Some(&fired),
                stop: None,
            };
            assert_eq!(bytes.next(), None);
            assert_eq!(bytes.stop, Some(Stop::Interrupted));
        }

        #[test]
        fn line_opts_debug_hides_the_closure() {
            let f = || false;
            let shown = format!("{:?}", opts(&f));
            assert!(shown.contains("interrupt: true"), "{shown}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(echo: bool, max_bytes: usize) -> LineOpts<'static> {
        LineOpts {
            echo,
            max_bytes,
            deadline: None,
            interrupt: None,
        }
    }

    /// Runs the editor over `input` with echo off and a 64-byte limit.
    fn run(input: &[u8]) -> (Result<EditEnd, TtyError>, Vec<u8>) {
        let mut buf = Zeroizing::new(Vec::with_capacity(64));
        let mut out = Vec::new();
        let end = edit(
            &mut input.iter().copied(),
            &mut buf,
            &opts(false, 64),
            &mut out,
        );
        (end, buf.to_vec())
    }

    #[test]
    fn utf16_keys_become_utf8_in_order() {
        fn typed(units: &[u16]) -> Vec<u8> {
            let mut keys = Utf16Keys::default();
            for unit in units {
                keys.push(*unit);
            }
            std::iter::from_fn(|| keys.pop()).collect()
        }
        let text = "a\u{e9}\u{20ac}\u{1f511}z";
        let units: Vec<u16> = text.encode_utf16().collect();
        assert_eq!(typed(&units), text.as_bytes());
        assert_eq!(
            typed(&[0, 0x1b, 0x61]),
            b"a",
            "arrows and Escape add nothing"
        );
        assert_eq!(typed(&[0xdc00, 0x61]), [0xff, 0x61]);
        assert!(std::str::from_utf8(&typed(&[0xd83d, 0x61])).is_err());
    }

    #[test]
    fn editor_handles_backspace_ctrl_u_ctrl_c() {
        assert_eq!(run(b"ab\x7fc\r"), (Ok(EditEnd::Enter), b"ac".to_vec()));
        assert_eq!(run(b"ab\x08c\n"), (Ok(EditEnd::Enter), b"ac".to_vec()));
        assert_eq!(run(b"xy\x15z\r"), (Ok(EditEnd::Enter), b"z".to_vec()));
        assert_eq!(run(b"a\x03"), (Err(TtyError::Cancelled), Vec::new()));
        assert_eq!(run(b"\x04"), (Err(TtyError::EndOfInput), Vec::new()));
        // Ctrl-D with text on the line does nothing.
        assert_eq!(run(b"a\x04b\r"), (Ok(EditEnd::Enter), b"ab".to_vec()));
        // One DEL removes both bytes of "é".
        assert_eq!(
            run("a\u{e9}\x7f\r".as_bytes()),
            (Ok(EditEnd::Enter), b"a".to_vec())
        );
        // DEL on an empty line does nothing.
        assert_eq!(run(b"\x7fa\r"), (Ok(EditEnd::Enter), b"a".to_vec()));
        // Other control bytes are ignored, and arrow keys are skipped whole.
        assert_eq!(
            run(b"a\x01\x09\x00b\x1b[Dc\x1bOAd\x1b[1;5Ce\r"),
            (Ok(EditEnd::Enter), b"abcde".to_vec())
        );
        // Enter inside an unfinished escape sequence still ends the line.
        assert_eq!(run(b"a\x1b[\r"), (Ok(EditEnd::Enter), b"a".to_vec()));
        // The input ran out before Enter.
        assert_eq!(run(b"ab"), (Ok(EditEnd::Eof), b"ab".to_vec()));
    }

    #[test]
    fn editor_never_echoes_when_echo_off() {
        let mut buf = Zeroizing::new(Vec::with_capacity(64));
        let mut out = Vec::new();
        let input = b"secret\x7f\x15abc\r";
        let end = edit(
            &mut input.iter().copied(),
            &mut buf,
            &opts(false, 64),
            &mut out,
        );
        assert_eq!(end, Ok(EditEnd::Enter));
        assert!(out.is_empty());

        // With echo on, typed bytes are shown and erased ones are rubbed out.
        let mut buf = Zeroizing::new(Vec::with_capacity(64));
        let mut out = Vec::new();
        let end = edit(
            &mut b"ab\x7f\r".iter().copied(),
            &mut buf,
            &opts(true, 64),
            &mut out,
        );
        assert_eq!(end, Ok(EditEnd::Enter));
        assert_eq!(out, b"ab\x08 \x08");
    }

    #[test]
    fn editor_refuses_past_max() {
        let mut buf = Zeroizing::new(Vec::with_capacity(64));
        let mut out = Vec::new();
        let end = edit(
            &mut b"abcde\r".iter().copied(),
            &mut buf,
            &opts(false, 4),
            &mut out,
        );
        assert_eq!(end, Err(TtyError::TooLong));
        assert!(buf.is_empty());

        // Exactly at the limit is fine.
        let mut buf = Zeroizing::new(Vec::with_capacity(64));
        let end = edit(
            &mut b"abcd\r".iter().copied(),
            &mut buf,
            &opts(false, 4),
            &mut out,
        );
        assert_eq!(end, Ok(EditEnd::Enter));
        assert_eq!(&buf[..], b"abcd");
    }

    #[test]
    fn editor_buffer_never_grows() {
        let mut buf = Zeroizing::new(Vec::with_capacity(1024));
        let (cap, ptr) = (buf.capacity(), buf.as_ptr());
        let input = vec![b'a'; 1024];
        let mut out = Vec::new();
        let end = edit(
            &mut input.iter().copied(),
            &mut buf,
            &opts(false, 4096),
            &mut out,
        );
        assert_eq!(end, Ok(EditEnd::Eof));
        assert_eq!(buf.len(), 1024);
        assert_eq!((buf.capacity(), buf.as_ptr()), (cap, ptr));

        // One byte more than the buffer holds is refused, not a reallocation.
        let end = edit(
            &mut b"b".iter().copied(),
            &mut buf,
            &opts(false, 4096),
            &mut out,
        );
        assert_eq!(end, Err(TtyError::TooLong));
        assert_eq!((buf.capacity(), buf.as_ptr()), (cap, ptr));
    }

    /// Run by hand in a terminal: `cargo test -p holm-platform --features tty
    /// manual_prompt -- --ignored --nocapture`, then type `abc`, a Backspace, `c` and
    /// Enter. Nothing should echo, and the terminal should echo again afterwards.
    #[test]
    #[ignore = "needs a person at a real terminal"]
    fn manual_prompt_on_a_real_tty() {
        let line = read_line("Type abc, Backspace, c, Enter (no echo): ", opts(false, 64))
            .unwrap()
            .unwrap();
        assert_eq!(line.as_str(), "abc");
    }

    /// Run by hand in a terminal: `cargo test -p holm-platform --features tty
    /// manual_typeahead -- --ignored --nocapture`, then type `xyz` (no Enter) during
    /// the 3-second pause, and `abc` and Enter at the prompt. `xyz` is typed before the
    /// prompt, so it echoes; raw mode's `Flush` must then discard it, so the line read
    /// is `abc`, not `xyzabc`.
    #[test]
    #[ignore = "needs a person at a real terminal"]
    fn manual_typeahead_is_discarded() {
        println!("Type xyz now (no Enter)...");
        std::thread::sleep(std::time::Duration::from_secs(3));
        let line = read_line("Now type abc, Enter (no echo): ", opts(false, 64))
            .unwrap()
            .unwrap();
        assert_eq!(line.as_str(), "abc");
    }
}
