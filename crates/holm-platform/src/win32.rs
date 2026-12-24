//! Every call Holm makes straight to Windows, behind small safe functions.
//!
//! This is the only module with `unsafe` for Windows, so it is the only one to review.
//! Each block has a `// SAFETY:` comment. Nothing here logs, and errors carry the
//! [`std::io::Error`] from Windows, which callers reduce to its kind.
//!
//! - Files: [`create_new_owner_only`] and [`create_dir_owner_only`] give a new file or
//!   folder an access list with two entries, this user and the system, that does not
//!   inherit from the folder above (the Windows match for mode 0600 and 0700).
//!   [`move_durable`] renames and returns only once the rename is on disk.
//! - Process: [`harden_process`] keeps crash reports free of memory contents.
//! - Time: [`awake_time`] is a clock that stands still while the computer sleeps, as the
//!   Mac and Linux clocks do, and [`utc_offset_secs`] is for display.
//! - Session: [`session_away`] is true while the screen is locked or another user is at it.
//! - Window (`gui-window`): [`hide_windows_from_capture`].
//! - Console (`tty`): [`console`], the password prompt's side of the console.

#![allow(
    unsafe_code,
    reason = "Windows has no safe binding in this dependency graph; each block has a \
              SAFETY comment"
)]

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    MoveFileExW,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK, WTSActive,
    WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

/// `text` as UTF-16 with a closing zero. Windows refuses a path with a zero inside, and
/// so does this.
fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = text.encode_wide().collect();
    if out.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    out.push(0);
    Ok(out)
}

/// Memory that Windows allocated with `LocalAlloc`, freed when this drops.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a Windows call documented to be freed with
        // `LocalFree`, and it is freed once, here.
        unsafe { LocalFree(self.0) };
    }
}

/// This user's security identifier as text (`S-1-5-21-...`).
fn user_sid() -> io::Result<String> {
    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo handle that needs no closing, and
    // `raw` is a valid place for the token handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `raw` is an open handle that nothing else owns.
    let _token = unsafe { OwnedHandle::from_raw_handle(raw) };
    // `TOKEN_USER` followed by the identifier it points to, at most 68 bytes. `u64`s keep
    // the buffer aligned for the pointer inside.
    let mut buf = [0_u64; 32];
    let mut len = 0_u32;
    // SAFETY: `buf` is writable for the given number of bytes, and `raw` is open until
    // `_token` drops at the end of this function.
    let ok = unsafe {
        GetTokenInformation(
            raw,
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call filled `buf` with a `TOKEN_USER`, and `buf` is aligned for it.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` points into `buf`, which is still alive, and `text` is a valid place
    // for the result.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _free = Local(text.cast());
    let mut units = Vec::new();
    let mut at = text;
    // SAFETY: `text` is a string that ends with a zero, and the loop stops there.
    unsafe {
        while *at != 0 {
            units.push(*at);
            at = at.add(1);
        }
    }
    String::from_utf16(&units).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// A security descriptor that lets in this user and the system, and nobody else, with
/// nothing inherited from the folder above. `inherit` is the flag text for its entries.
fn owner_only(inherit: &str) -> io::Result<Local> {
    let sid = user_sid()?;
    // `P` stops inheritance. `FA` is full access. `SY` is the system account, which
    // backups and disk repair run as.
    let text = format!("D:P(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)");
    let text = wide(OsStr::new(&text))?;
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `text` ends with a zero and outlives the call, and `descriptor` is a valid
    // place for the result.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Local(descriptor))
}

/// `descriptor` in the shape the create calls take. It must outlive the result's use.
fn attributes(descriptor: &Local) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    }
}

/// Creates a new file for writing that only this user and the system can open. Fails with
/// [`io::ErrorKind::AlreadyExists`] if anything is at `path`. A drive with no access lists
/// (FAT, exFAT) ignores that part.
pub(crate) fn create_new_owner_only(path: &Path) -> io::Result<File> {
    let descriptor = owner_only("")?;
    let attributes = attributes(&descriptor);
    let path = wide(path.as_os_str())?;
    // SAFETY: `path` ends with a zero; `attributes` and the descriptor it points to live
    // until after the call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &raw const attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `handle` is an open file handle nothing else owns.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Creates one folder that only this user and the system can open. What is created in it
/// later gets the same access list.
pub(crate) fn create_dir_owner_only(path: &Path) -> io::Result<()> {
    let descriptor = owner_only("OICI")?;
    let attributes = attributes(&descriptor);
    let path = wide(path.as_os_str())?;
    // SAFETY: as in `create_new_owner_only`.
    if unsafe { CreateDirectoryW(path.as_ptr(), &raw const attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Renames `from` to `to` on the same drive, and returns only once the change is on disk.
/// With `replace`, a file already at `to` is replaced in one step; without it that is
/// [`io::ErrorKind::AlreadyExists`].
///
/// A virus scanner or a backup can hold a file open for a moment, which makes Windows
/// refuse the rename. So a refusal is tried again for about a quarter of a second.
pub(crate) fn move_durable(from: &Path, to: &Path, replace: bool) -> io::Result<()> {
    const TRIES: u32 = 10;
    const PAUSE: Duration = Duration::from_millis(25);
    let from = wide(from.as_os_str())?;
    let to = wide(to.as_os_str())?;
    let mut flags = MOVEFILE_WRITE_THROUGH;
    if replace {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }
    let mut left = TRIES;
    loop {
        // SAFETY: both paths end with a zero and outlive the call.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } != 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        let busy = matches!(
            e.raw_os_error().map(i32::cast_unsigned),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
        );
        left -= 1;
        if !busy || left == 0 {
            return Err(e);
        }
        std::thread::sleep(PAUSE);
    }
}

/// Asks Windows to keep this program's memory out of crash reports: no crash dialog or
/// dump for an ordinary crash, and no heap in a report made anyway.
pub(crate) fn harden_process() -> io::Result<()> {
    // SAFETY: both calls only set flags for this process.
    let result = unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)
    };
    if result < 0 {
        return Err(io::Error::from(io::ErrorKind::Other));
    }
    Ok(())
}

/// Time since the computer started, without the time it slept. `Instant` on Windows
/// counts sleep, so Holm could not tell that the computer had slept.
pub(crate) fn awake_time() -> Duration {
    let mut ticks = 0_u64;
    // SAFETY: `ticks` is a valid place for the result. The call can't fail with a valid
    // pointer; if it did, `ticks` stays 0.
    unsafe { QueryUnbiasedInterruptTime(&raw mut ticks) };
    // One tick is 100 nanoseconds.
    Duration::from_nanos(ticks.saturating_mul(100))
}

/// Whether the user is away from this session: the screen is locked, or another user has
/// taken the screen. `None` when Windows does not say.
#[must_use]
pub fn session_away() -> Option<bool> {
    let mut data: *mut u16 = ptr::null_mut();
    let mut len = 0_u32;
    // SAFETY: `data` and `len` are valid places for the results.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &raw mut data,
            &raw mut len,
        )
    };
    if ok == 0 || data.is_null() {
        return None;
    }
    let mut away = None;
    if len as usize >= size_of::<WTSINFOEXW>() {
        // SAFETY: Windows returned at least a whole `WTSINFOEXW` at `data`. It is copied
        // out unaligned, so the address needs no alignment. Level 1 is the only level
        // there is, and it is checked before that part of the union is read.
        unsafe {
            let info = ptr::read_unaligned(data.cast::<WTSINFOEXW>());
            if info.Level == 1 {
                let level = info.Data.WTSInfoExLevel1;
                let locked = level.SessionFlags.cast_unsigned() == WTS_SESSIONSTATE_LOCK;
                away = Some(locked || level.SessionState != WTSActive);
            }
        }
    }
    // SAFETY: `data` came from the call above, which says to free it this way, once.
    unsafe { WTSFreeMemory(data.cast()) };
    away
}

/// Seconds east of UTC now, daylight saving included. For display only.
#[cfg(feature = "gui-window")]
pub(crate) fn utc_offset_secs() -> i32 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

    /// `GetTimeZoneInformation`'s answers.
    const STANDARD: u32 = 1;
    const DAYLIGHT: u32 = 2;

    let mut zone = TIME_ZONE_INFORMATION::default();
    // SAFETY: `zone` is a valid place for the result.
    let season = unsafe { GetTimeZoneInformation(&raw mut zone) };
    if season == u32::MAX {
        return 0;
    }
    // Windows gives minutes to add to local time to reach UTC, so the sign flips.
    let minutes = zone.Bias
        + match season {
            STANDARD => zone.StandardBias,
            DAYLIGHT => zone.DaylightBias,
            _ => 0,
        };
    minutes.saturating_mul(-60)
}

/// Turns capture protection on or off for every visible window of this thread. Returns how
/// many there were, or `None` if Windows refused one.
#[cfg(feature = "gui-window")]
pub(crate) fn hide_windows_from_capture(hide: bool) -> Option<usize> {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, GetWindowDisplayAffinity, IsWindowVisible, SetWindowDisplayAffinity,
        WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WDA_NONE,
    };

    struct Walk {
        hide: bool,
        seen: usize,
        refused: bool,
    }

    unsafe extern "system" fn visit(window: HWND, walk: LPARAM) -> i32 {
        // SAFETY: `walk` is the address of the `Walk` below, which outlives the walk, and
        // Windows makes these calls one at a time on this same thread. `window` is a live
        // window of this thread for the length of the call.
        unsafe {
            let walk = &mut *(walk as *mut Walk);
            if IsWindowVisible(window) == 0 {
                return 1;
            }
            walk.seen += 1;
            let mut now = 0_u32;
            if GetWindowDisplayAffinity(window, &raw mut now) != 0 && (now != WDA_NONE) == walk.hide
            {
                return 1;
            }
            // `WDA_EXCLUDEFROMCAPTURE` needs Windows 10 version 2004. Before that,
            // `WDA_MONITOR` shows the window as a black box.
            let done = if walk.hide {
                SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) != 0
                    || SetWindowDisplayAffinity(window, WDA_MONITOR) != 0
            } else {
                SetWindowDisplayAffinity(window, WDA_NONE) != 0
            };
            walk.refused |= !done;
        }
        1
    }

    let mut walk = Walk {
        hide,
        seen: 0,
        refused: false,
    };
    // SAFETY: `visit` matches the signature Windows calls, and `walk` outlives the call,
    // which returns only after the last visit.
    unsafe { EnumThreadWindows(GetCurrentThreadId(), Some(visit), &raw mut walk as LPARAM) };
    (!walk.refused).then_some(walk.seen)
}

/// The console, for the prompt in [`crate::tty`].
#[cfg(feature = "tty")]
pub(crate) mod console {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::io::AsRawHandle as _;
    use std::ptr;
    use std::sync::{Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Console::{
        FlushConsoleInputBuffer, GetConsoleMode, INPUT_RECORD, KEY_EVENT, ReadConsoleInputW,
        SetConsoleMode, WriteConsoleW,
    };
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};

    use crate::tty::{TtyError, Utf16Keys};

    /// The Alt key. Releasing it carries a character typed on the number pad.
    const VK_MENU: u16 = 0x12;

    /// The console this process is attached to, whatever its standard input and output
    /// are redirected to.
    pub(crate) struct Tty {
        input: File,
        output: File,
        /// Text of a key not handed out yet, and the first half of a character that
        /// Windows sends in two.
        keys: Mutex<Utf16Keys>,
        /// The first bytes of a character that is not whole yet.
        partial: Mutex<Vec<u8>>,
        polling: bool,
    }

    /// Puts the saved console mode back when it drops, after discarding unread input if
    /// `flush_input` is set.
    pub(crate) struct ModeGuard<'a> {
        tty: &'a Tty,
        saved: u32,
        pub(crate) flush_input: bool,
    }

    impl Drop for ModeGuard<'_> {
        fn drop(&mut self) {
            // SAFETY: the handle is open for as long as `tty` is borrowed. Errors are
            // dropped on purpose, as on Unix.
            unsafe {
                if self.flush_input {
                    FlushConsoleInputBuffer(self.tty.input_handle());
                }
                SetConsoleMode(self.tty.input_handle(), self.saved);
            }
        }
    }

    impl Tty {
        /// Opens the console for reading and writing. When `polling`, a read gives up
        /// after 0.1 s with zero bytes, as the Unix terminal mode does.
        pub(crate) fn open(polling: bool) -> Result<Tty, TtyError> {
            // The names are Windows' own for the attached console. Both need read and
            // write access for the mode calls.
            let open = |name: &str| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(name)
                    .map_err(|_| TtyError::NoTerminal)
            };
            Ok(Tty {
                input: open("CONIN$")?,
                output: open("CONOUT$")?,
                keys: Mutex::new(Utf16Keys::default()),
                partial: Mutex::new(Vec::with_capacity(4)),
                polling,
            })
        }

        fn input_handle(&self) -> HANDLE {
            self.input.as_raw_handle()
        }

        /// Turns off echo, line editing and the Ctrl-C signal, and discards what was typed
        /// before the prompt appeared.
        pub(crate) fn raw_mode(&self) -> Result<ModeGuard<'_>, TtyError> {
            let mut saved = 0_u32;
            // SAFETY: the handle is open and `saved` is a valid place for the mode.
            if unsafe { GetConsoleMode(self.input_handle(), &raw mut saved) } == 0 {
                return Err(TtyError::NoTerminal);
            }
            let guard = ModeGuard {
                tty: self,
                saved,
                flush_input: false,
            };
            // SAFETY: the handle is open; both calls change only this console's input.
            let ok = unsafe {
                SetConsoleMode(self.input_handle(), 0) != 0
                    && FlushConsoleInputBuffer(self.input_handle()) != 0
            };
            if ok {
                Ok(guard)
            } else {
                Err(TtyError::Io(io::Error::last_os_error().kind()))
            }
        }

        /// Reads one console event and adds its text, if it is a key with text. It must be
        /// called only when an event is waiting.
        fn take_event(&self, keys: &mut Utf16Keys) -> io::Result<()> {
            let mut record = INPUT_RECORD::default();
            let mut count = 0_u32;
            // SAFETY: `record` has room for the one event asked for.
            let ok = unsafe {
                ReadConsoleInputW(self.input_handle(), &raw mut record, 1, &raw mut count)
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if count == 1 && u32::from(record.EventType) == KEY_EVENT {
                // SAFETY: the event type says that this is the key part of the union, and
                // the wide call fills the wide character.
                let (down, vk, repeat, unit) = unsafe {
                    let key = record.Event.KeyEvent;
                    (
                        key.bKeyDown != 0,
                        key.wVirtualKeyCode,
                        key.wRepeatCount,
                        key.uChar.UnicodeChar,
                    )
                };
                if down || vk == VK_MENU {
                    for _ in 0..repeat.max(1) {
                        keys.push(unit);
                    }
                }
            }
            // The event holds a typed character. A plain store could be dropped as unused.
            // SAFETY: `record` is a valid, exclusive place, and all zeros is a valid value.
            unsafe { ptr::write_volatile(&raw mut record, INPUT_RECORD::default()) };
            Ok(())
        }
    }

    impl Read for &Tty {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            const SLICE: Duration = Duration::from_millis(100);
            let Some(slot) = out.first_mut() else {
                return Ok(0);
            };
            let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            let started = Instant::now();
            loop {
                if let Some(byte) = keys.pop() {
                    *slot = byte;
                    return Ok(1);
                }
                let wait = if self.polling {
                    let left = SLICE.saturating_sub(started.elapsed());
                    if left.is_zero() {
                        return Ok(0);
                    }
                    // Rounded up, so a slice is never cut short.
                    u32::try_from(left.as_millis()).unwrap_or(0) + 1
                } else {
                    INFINITE
                };
                // SAFETY: the handle is open for as long as `self` is borrowed.
                match unsafe { WaitForSingleObject(self.input_handle(), wait) } {
                    WAIT_OBJECT_0 => self.take_event(&mut keys)?,
                    WAIT_FAILED => return Err(io::Error::last_os_error()),
                    _ => {}
                }
            }
        }
    }

    impl Write for &Tty {
        /// Writes text. Bytes come one at a time while echoing, so a character that is not
        /// whole yet is kept for the next call.
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut partial = self.partial.lock().unwrap_or_else(PoisonError::into_inner);
            partial.extend_from_slice(bytes);
            let whole = match std::str::from_utf8(&partial) {
                Ok(text) => text.len(),
                Err(e) if e.error_len().is_none() => e.valid_up_to(),
                Err(_) => {
                    partial.clear();
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
            };
            let text = std::str::from_utf8(&partial[..whole]).unwrap_or("");
            let units: Vec<u16> = text.encode_utf16().collect();
            let mut rest = &units[..];
            while !rest.is_empty() {
                let mut done = 0_u32;
                // SAFETY: `rest` is readable for the given number of units, and `done` is
                // a valid place for the count.
                let ok = unsafe {
                    WriteConsoleW(
                        self.output.as_raw_handle(),
                        rest.as_ptr(),
                        u32::try_from(rest.len()).unwrap_or(u32::MAX),
                        &raw mut done,
                        ptr::null(),
                    )
                };
                if ok == 0 || done == 0 {
                    partial.clear();
                    return Err(io::Error::last_os_error());
                }
                rest = rest.get(done as usize..).unwrap_or(&[]);
            }
            partial.drain(..whole);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn new_file_is_private_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new");
        create_new_owner_only(&path)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"x");
        assert_eq!(
            create_new_owner_only(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[test]
    fn access_list_names_this_user_and_the_system_only() {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
            SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

        fn dacl(path: &Path) -> String {
            let path = wide(path.as_os_str()).unwrap();
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let mut text: *mut u16 = ptr::null_mut();
            let mut len = 0_u32;
            // SAFETY: all pointers are valid places, `path` ends with a zero, and both
            // results are freed by `Local`.
            unsafe {
                let got = GetNamedSecurityInfoW(
                    path.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &raw mut descriptor,
                );
                assert_eq!(got, 0);
                let _free = Local(descriptor);
                let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &raw mut text,
                    &raw mut len,
                );
                assert_ne!(ok, 0);
                let _free = Local(text.cast());
                let units = std::slice::from_raw_parts(text, len as usize);
                String::from_utf16_lossy(units)
                    .trim_end_matches('\0')
                    .to_owned()
            }
        }

        let sid = user_sid().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("folder");
        create_dir_owner_only(&folder).unwrap();
        let file = folder.join("file");
        drop(create_new_owner_only(&file).unwrap());
        for path in [&folder, &file] {
            let text = dacl(path);
            assert_eq!(text.matches("(A;").count(), 2, "{text}");
            assert_eq!(text.matches('(').count(), 2, "{text}");
            assert!(text.contains(";;;SY)"), "{text}");
        }
    }

    #[test]
    fn move_replaces_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, b"new").unwrap();
        std::fs::write(&b, b"old").unwrap();
        assert_eq!(
            move_durable(&a, &b, false).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&b).unwrap(), b"old");
        move_durable(&a, &b, true).unwrap();
        assert_eq!(std::fs::read(&b).unwrap(), b"new");
        assert!(!a.exists());
    }

    #[test]
    fn awake_time_moves_forward() {
        let before = awake_time();
        std::thread::sleep(Duration::from_millis(50));
        assert!(awake_time() > before);
    }

    #[test]
    fn hardening_and_session_state_answer() {
        harden_process().unwrap();
        // The answer depends on the computer; the call must only come back.
        let _ = session_away();
    }
}
