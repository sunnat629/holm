#![forbid(unsafe_code)]
//! Turn off core dumps so a crash cannot write process memory to disk.
//!
//! On Unix this sets `RLIMIT_CORE` to 0, both the soft and the hard limit, through
//! rustix's safe `setrlimit`. That is not enough on Linux: where a crash handler such as
//! systemd-coredump collects dumps, the kernel ignores that limit. So there the process is
//! also marked as not dumpable, which turns the handler off for it too, and keeps other
//! programs of the same user from attaching to it as a debugger or reading its memory. On
//! Windows it asks for no crash dialog and dump, and for no heap in a crash report.
//!
//! Call it once at process start. A failure is not fatal: the caller prints a short line
//! and continues.

use std::io;

/// Keeps this process's memory out of core dumps and crash reports.
///
/// # Errors
/// The first OS call that failed; the ones after it are not made.
pub fn disable_core_dumps() -> io::Result<()> {
    #[cfg(unix)]
    {
        rustix::process::setrlimit(
            rustix::process::Resource::Core,
            rustix::process::Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )?;
    }
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    #[cfg(windows)]
    crate::win32::harden_process()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_core_dumps_sets_rlimit_core_to_zero() {
        disable_core_dumps().unwrap();
        #[cfg(unix)]
        {
            let lim = rustix::process::getrlimit(rustix::process::Resource::Core);
            assert_eq!(lim.current, Some(0));
            assert_eq!(lim.maximum, Some(0));
        }
        #[cfg(target_os = "linux")]
        assert_eq!(
            rustix::process::dumpable_behavior(),
            Ok(rustix::process::DumpableBehavior::NotDumpable)
        );
    }
}
