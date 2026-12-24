//! Holm's desktop app, built on egui (eframe with the `glow` renderer).
//!
//! The library holds the GUI code so `egui_kittest` can test it headless; the
//! `holm-gui` binary only parses its arguments and opens the window. The same code runs on
//! macOS, Windows and Linux; everything that differs between them is in `holm-platform`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(all(feature = "dev-unlock", not(debug_assertions)))]
compile_error!("the dev-unlock feature is for debug builds only");

pub mod app;
pub mod capture;
pub mod clipboard;
#[cfg(all(feature = "dev-unlock", debug_assertions))]
/// Debug-only unlock of an existing vault from an environment variable.
pub mod dev_unlock;
pub mod file_dialog;
pub mod fonts;
pub mod messages;
pub mod rows;
mod screens;
pub mod secret_input;
pub mod theme;
pub mod widgets;
pub mod worker;
