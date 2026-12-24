//! The `holm-gui` binary: opens Holm's window on macOS, Windows and Linux.
//!
//! `--vault <path>` picks another vault file (for manual testing); without it the
//! vault is at the default path (`holm_platform::paths::default_vault_path`).

// A release build on Windows opens no console window behind the app. A debug build keeps
// it, for messages while developing.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use eframe::egui;
use holm_crypto::kdf::KdfParams;
use holm_gui::app::{AppConfig, HolmApp};
use holm_gui::clipboard::SystemClipboard;
use holm_platform::clock::SystemClock;

/// Every freed block is zeroed before it goes back to the system, so a secret that was
/// once in the heap does not linger in freed pages.
#[global_allocator]
static ALLOC: holm_platform::zeroing_alloc::ZeroingAlloc =
    holm_platform::zeroing_alloc::ZeroingAlloc::new();

fn main() -> ExitCode {
    if holm_platform::hardening::disable_core_dumps().is_err() {
        eprintln!("Holm could not disable core dumps.");
    }
    run()
}

/// Shown for any argument list other than none or `--vault <path>`.
const USAGE: &str = "usage: holm-gui [--vault <path>]";

/// Parses the arguments after the program name: none, or `--vault <path>` with a
/// non-empty path. `Ok(None)` means "use the default path".
fn parse_args(mut args: impl Iterator<Item = OsString>) -> Result<Option<PathBuf>, ()> {
    let Some(first) = args.next() else {
        return Ok(None);
    };
    if first != "--vault" {
        return Err(());
    }
    match (args.next(), args.next()) {
        (Some(path), None) if !path.is_empty() => Ok(Some(PathBuf::from(path))),
        _ => Err(()),
    }
}

/// The window's icon, for the taskbar on Windows and Linux.
///
/// An empty icon on macOS, on purpose. With no icon set, eframe 0.37 would load its own
/// egui logo and apply it as the app icon at runtime, which hides the bundle's Holm.icns in
/// the Dock. eframe treats an empty `IconData` as "none" and skips the call, so macOS keeps
/// the bundle icon.
fn icon() -> egui::IconData {
    /// 64 by 64 pixels, four bytes each, made from `packaging/holm-icon-256.png`.
    #[cfg(not(target_os = "macos"))]
    const PIXELS: &[u8; 64 * 64 * 4] = include_bytes!("../assets/icon-64.rgba");

    #[cfg(target_os = "macos")]
    return egui::IconData::default();
    #[cfg(not(target_os = "macos"))]
    egui::IconData {
        rgba: PIXELS.to_vec(),
        width: 64,
        height: 64,
    }
}

/// Says why Holm can't start, with fixed text only. A Windows release build has no console
/// to print on, so there it is a message box.
fn say(text: &str) {
    if cfg!(all(windows, not(debug_assertions))) {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("Holm")
            .set_description(text)
            .show();
    } else {
        eprintln!("{text}");
    }
}

/// The window options. `clipboard_shortcuts` stays off so egui never turns Cmd+C/X/V
/// (or Ctrl) into copy or paste events (Security decision, clipboard in Phase 3).
fn native_options() -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Holm")
            .with_inner_size([1000.0, 680.0])
            .with_icon(icon()),
        renderer: eframe::Renderer::Glow,
        clipboard_shortcuts: false,
        // A flat 2D UI needs none of these. They are the eframe defaults, spelled out
        // so a dependency bump cannot quietly add a depth, stencil or MSAA buffer
        // (each one grows the window's GPU memory).
        depth_buffer: 0,
        stencil_buffer: 0,
        multisampling: 0,
        ..Default::default()
    }
}

/// Picks the vault path, then runs the window until it closes.
fn run() -> ExitCode {
    let vault_path = match parse_args(std::env::args_os().skip(1)) {
        Ok(Some(path)) => path,
        Ok(None) => match holm_platform::paths::default_vault_path() {
            Some(path) => path,
            None => {
                say("Holm could not find your home folder. Start it with --vault <path>.");
                return ExitCode::from(1);
            }
        },
        Err(()) => {
            say(USAGE);
            return ExitCode::from(2);
        }
    };
    let options = native_options();
    // On the main thread, before the window opens: the sleep, screen lock and
    // logout observers. `None` only off the main thread; the wall-clock check in
    // `tick` still catches a sleep then.
    let lock_events = holm_platform::window::LockEvents::install();
    let result = eframe::run_native(
        "Holm",
        options,
        Box::new(|cc| {
            holm_gui::fonts::install_fonts(&cc.egui_ctx);
            holm_gui::theme::install(&cc.egui_ctx);
            let app = HolmApp::new(AppConfig {
                vault_path,
                kdf: KdfParams::DEFAULT,
                session_clock: Box::new(SystemClock::new()),
                ui_clock: Box::new(SystemClock::new()),
                // Opened on first copy or paste, not here.
                clipboard: Box::new(SystemClipboard::new()),
                file_dialog: Box::new(holm_gui::file_dialog::RfdDialog),
                lock_events,
                capture: Box::new(holm_gui::capture::SystemCapture),
            });
            #[cfg(all(feature = "dev-unlock", debug_assertions))]
            let app = match holm_gui::dev_unlock::password_from_env() {
                Some(pw) => {
                    eprintln!("dev-unlock: unlocking from the environment (debug build only).");
                    app.with_dev_password(pw)
                }
                None => app,
            };
            Ok(Box::new(app))
        }),
    );
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            // Fixed text only: the library error's text could name a path.
            say("Holm could not open its window.");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Option<PathBuf>, ()> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn egui_clipboard_shortcuts_stay_off() {
        assert!(!native_options().clipboard_shortcuts);
    }

    #[test]
    fn no_arguments_use_the_default_path() {
        assert_eq!(parse(&[]), Ok(None));
    }

    #[test]
    fn vault_flag_takes_one_path() {
        assert_eq!(
            parse(&["--vault", "/tmp/x/holm.vault"]),
            Ok(Some(PathBuf::from("/tmp/x/holm.vault")))
        );
    }

    #[test]
    fn anything_else_is_a_usage_error() {
        for args in [
            &["--vault"][..],
            &["--vault", ""],
            &["--vault", "a", "b"],
            &["--help"],
            &["holm.vault"],
            &["--vault=a"],
        ] {
            assert_eq!(parse(args), Err(()), "{args:?}");
        }
    }
}
