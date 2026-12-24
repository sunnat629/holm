#![forbid(unsafe_code)]
//! Where the vault lives by default, and the folder that holds it.
//!
//! - macOS: `~/Library/Application Support/Holm/holm.vault` (spec §8.0);
//! - Windows: `%LOCALAPPDATA%\Holm\holm.vault`, which is not copied to other computers
//!   the way `%APPDATA%` can be in a company network;
//! - Linux: `~/.local/share/Holm/holm.vault`, or under `XDG_DATA_HOME` if that is set.
//!
//! Rules kept here:
//! - the folder comes from the environment and must be an absolute path, never a
//!   relative or empty one (which would put the vault under the current directory);
//! - [`ensure_vault_dir`] creates only the last folder (`Holm`), owner-only (0700 on
//!   Unix, an access list with only this user and the system on Windows), never a whole
//!   chain of parents. The one exception is the default path on Linux, where a new user
//!   may not have `~/.local/share` yet;
//! - an existing folder must be a real directory (a symlink is refused, never
//!   followed) and, on Unix, must not be group or world writable; Holm never
//!   changes its mode;
//! - errors carry the [`std::io::ErrorKind`] only, never a path.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use holm_core::store::StoreError;

/// The folder that holds Holm's files, inside the system's folder for app data.
pub const APP_DIR_NAME: &str = "Holm";

/// The vault's file name inside [`APP_DIR_NAME`].
pub const VAULT_FILE_NAME: &str = "holm.vault";

/// The operating systems whose default folder differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Os {
    Mac,
    Windows,
    Linux,
}

/// The system this build is for. Any other Unix follows the Linux rule.
const HERE: Os = if cfg!(target_os = "macos") {
    Os::Mac
} else if cfg!(windows) {
    Os::Windows
} else {
    Os::Linux
};

/// The default vault path for this user, or `None` if the environment does not name an
/// absolute folder for it.
#[must_use]
pub fn default_vault_path() -> Option<PathBuf> {
    data_dir(HERE, |name| std::env::var_os(name))
        .map(|dir| dir.join(APP_DIR_NAME).join(VAULT_FILE_NAME))
}

/// The system's folder for app data. `var` reads an environment variable.
fn data_dir(os: Os, var: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let absolute = |name: &str| {
        var(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    match os {
        Os::Mac => absolute("HOME").map(|h| h.join("Library").join("Application Support")),
        Os::Windows => absolute("LOCALAPPDATA"),
        // The XDG rules say to ignore a relative `XDG_DATA_HOME`.
        Os::Linux => absolute("XDG_DATA_HOME")
            .or_else(|| absolute("HOME").map(|h| h.join(".local").join("share"))),
    }
}

/// Makes sure the folder that holds `vault_path` exists and is safe to use.
///
/// A missing folder is created on its own (its parent must already exist, except for the
/// default path on Linux), with mode 0700 on Unix and an owner-only access list on
/// Windows. An existing one must be a real directory, and on Unix none of the group or
/// world write bits (`0o022`) may be set; Holm never changes its mode.
/// Calling this again on a good folder is fine.
///
/// # Errors
/// - [`StoreError::NotARegularFile`] if the folder's name is taken by something that
///   is not a directory, such as a symlink (never followed) or a file;
/// - [`StoreError::Io`] with [`ErrorKind::PermissionDenied`] if the folder is group
///   or world writable (Unix);
/// - [`StoreError::Io`] with [`ErrorKind::NotFound`] if the folder's parent is
///   missing;
/// - [`StoreError::Io`] with [`ErrorKind::InvalidInput`] if `vault_path` has no
///   parent folder;
/// - [`StoreError::Io`] with the OS error's kind for any other failure.
pub fn ensure_vault_dir(vault_path: &Path) -> Result<(), StoreError> {
    let dir = match vault_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => return Err(StoreError::Io(ErrorKind::InvalidInput)),
    };
    match fs::symlink_metadata(dir) {
        Ok(meta) => check_existing_dir(&meta),
        Err(e) if e.kind() == ErrorKind::NotFound => match create_vault_dir(vault_path, dir) {
            Ok(()) => Ok(()),
            // Something appeared between the check and the create: check it instead.
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(dir).map_err(|e| StoreError::Io(e.kind()))?;
                check_existing_dir(&meta)
            }
            Err(e) => Err(StoreError::Io(e.kind())),
        },
        Err(e) => Err(StoreError::Io(e.kind())),
    }
}

/// Accepts a real directory that is not group or world writable (Unix).
fn check_existing_dir(meta: &fs::Metadata) -> Result<(), StoreError> {
    if !meta.file_type().is_dir() {
        return Err(StoreError::NotARegularFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(StoreError::Io(ErrorKind::PermissionDenied));
        }
    }
    Ok(())
}

/// Creates `dir`, and for the default path on Linux its missing parents too.
fn create_vault_dir(vault_path: &Path, dir: &Path) -> std::io::Result<()> {
    if HERE == Os::Linux
        && default_vault_path().as_deref() == Some(vault_path)
        && let Some(parent) = dir.parent()
    {
        create_owner_only_dir(parent, true)?;
    }
    create_owner_only_dir(dir, false)
}

/// Creates `dir`, owner-only. With `parents`, any missing folder above it too, and a
/// folder that is already there is fine.
#[cfg(unix)]
fn create_owner_only_dir(dir: &Path, parents: bool) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(parents)
        .mode(0o700)
        .create(dir)
}

/// Creates `dir` only, with an access list that names this user and the system.
#[cfg(windows)]
fn create_owner_only_dir(dir: &Path, _parents: bool) -> std::io::Result<()> {
    crate::win32::create_dir_owner_only(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path on the system that runs the tests.
    fn root() -> &'static str {
        if cfg!(windows) { "C:\\base" } else { "/base" }
    }

    /// [`data_dir`] with only these variables set.
    fn with(os: Os, vars: &[(&str, &str)]) -> Option<PathBuf> {
        data_dir(os, |name| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| OsString::from(v))
        })
    }

    #[test]
    fn each_system_has_its_own_folder() {
        let base = Path::new(root());
        assert_eq!(
            with(Os::Mac, &[("HOME", root())]),
            Some(base.join("Library").join("Application Support"))
        );
        assert_eq!(
            with(Os::Windows, &[("LOCALAPPDATA", root()), ("HOME", root())]),
            Some(base.to_path_buf())
        );
        assert_eq!(
            with(Os::Linux, &[("HOME", root())]),
            Some(base.join(".local").join("share"))
        );
        assert_eq!(
            with(Os::Linux, &[("HOME", "x"), ("XDG_DATA_HOME", root())]),
            Some(base.to_path_buf())
        );
        assert_eq!(
            with(Os::Linux, &[("HOME", root()), ("XDG_DATA_HOME", "x")]),
            Some(base.join(".local").join("share")),
            "a relative XDG_DATA_HOME is ignored"
        );
    }

    #[test]
    fn missing_empty_or_relative_folders_are_none() {
        for os in [Os::Mac, Os::Windows, Os::Linux] {
            assert_eq!(with(os, &[]), None);
            for bad in ["", ".", "relative/home"] {
                let vars = [("HOME", bad), ("LOCALAPPDATA", bad), ("XDG_DATA_HOME", bad)];
                assert_eq!(with(os, &vars), None, "{bad:?}");
            }
        }
    }

    #[test]
    fn default_path_ends_in_holm_holm_vault() {
        if let Some(path) = default_vault_path() {
            assert!(path.is_absolute());
            assert!(path.ends_with(Path::new(APP_DIR_NAME).join(VAULT_FILE_NAME)));
        }
    }

    #[test]
    fn vault_dir_is_created_once() {
        let parent = tempfile::tempdir().unwrap();
        let vault = parent.path().join(APP_DIR_NAME).join(VAULT_FILE_NAME);
        ensure_vault_dir(&vault).unwrap();
        assert!(parent.path().join(APP_DIR_NAME).is_dir());
        assert_eq!(ensure_vault_dir(&vault), Ok(()), "a second call is fine");
    }

    #[test]
    fn path_without_parent_is_invalid_input() {
        assert_eq!(
            ensure_vault_dir(Path::new("holm.vault")),
            Err(StoreError::Io(ErrorKind::InvalidInput))
        );
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn mode(path: &Path) -> u32 {
            fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
        }

        #[test]
        fn vault_dir_is_owner_only() {
            let parent = tempfile::tempdir().unwrap();
            let vault = parent.path().join(APP_DIR_NAME).join(VAULT_FILE_NAME);
            ensure_vault_dir(&vault).unwrap();
            assert_eq!(mode(&parent.path().join(APP_DIR_NAME)), 0o700);
            assert_eq!(ensure_vault_dir(&vault), Ok(()), "a second call is fine");
            assert!(!vault.exists(), "no vault file is created");
        }

        #[test]
        fn vault_dir_symlink_refused() {
            let parent = tempfile::tempdir().unwrap();
            let target = parent.path().join("elsewhere");
            fs::create_dir(&target).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
            let link = parent.path().join(APP_DIR_NAME);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert_eq!(
                ensure_vault_dir(&link.join(VAULT_FILE_NAME)),
                Err(StoreError::NotARegularFile)
            );
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "the link is left alone"
            );
            assert_eq!(mode(&target), 0o700, "the target is untouched");
            assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        }

        #[test]
        fn plain_file_in_place_of_dir_refused() {
            let parent = tempfile::tempdir().unwrap();
            let file = parent.path().join(APP_DIR_NAME);
            fs::write(&file, b"").unwrap();
            assert_eq!(
                ensure_vault_dir(&file.join(VAULT_FILE_NAME)),
                Err(StoreError::NotARegularFile)
            );
        }

        #[test]
        fn missing_parent_is_not_found() {
            let parent = tempfile::tempdir().unwrap();
            let vault = parent
                .path()
                .join("missing")
                .join(APP_DIR_NAME)
                .join(VAULT_FILE_NAME);
            assert_eq!(
                ensure_vault_dir(&vault),
                Err(StoreError::Io(ErrorKind::NotFound))
            );
            assert!(!parent.path().join("missing").exists(), "not recursive");
        }

        #[test]
        fn world_writable_dir_refused() {
            let parent = tempfile::tempdir().unwrap();
            let dir = parent.path().join(APP_DIR_NAME);
            let vault = dir.join(VAULT_FILE_NAME);
            fs::create_dir(&dir).unwrap();
            for (bits, expected) in [
                (0o777, Err(StoreError::Io(ErrorKind::PermissionDenied))),
                (0o775, Err(StoreError::Io(ErrorKind::PermissionDenied))),
                (0o757, Err(StoreError::Io(ErrorKind::PermissionDenied))),
                (0o755, Ok(())),
            ] {
                fs::set_permissions(&dir, fs::Permissions::from_mode(bits)).unwrap();
                assert_eq!(ensure_vault_dir(&vault), expected, "{bits:o}");
                assert_eq!(mode(&dir), bits, "mode is never changed ({bits:o})");
            }
        }
    }
}
