//! Holm command-line app.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;
use std::rc::Rc;

use holm_cli::term::RealTerminal;
use holm_cli::{Clip, Env};
use holm_crypto::kdf::KdfParams;
use holm_platform::clipboard::ConcealedClipboard;
use holm_platform::clock::SystemClock;
use holm_platform::paths::default_vault_path;

/// Every freed block is zeroed before it goes back to the system, so a secret that was
/// once in the heap does not linger in freed pages.
#[global_allocator]
static ALLOC: holm_platform::zeroing_alloc::ZeroingAlloc =
    holm_platform::zeroing_alloc::ZeroingAlloc::new();

fn main() -> ExitCode {
    if holm_platform::hardening::disable_core_dumps().is_err() {
        eprintln!("Holm could not disable core dumps.");
    }
    // The arguments are the only thing read from the process environment.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let stderr = io::stderr();
    let mut err = stderr.lock();
    let inv = match holm_cli::args::parse(&args) {
        Ok(inv) => inv,
        Err(e) => return holm_cli::usage_error(&e, &mut err),
    };
    let env = Env {
        kdf: KdfParams::DEFAULT,
        clock: Box::new(|| Box::new(SystemClock::new())),
        default_vault: default_vault_path(),
        // Opened only by a `--copy` command, not at start-up.
        clip: Box::new(|| Ok(Box::new(ConcealedClipboard::open()?) as Box<dyn Clip>)),
        console_owner: Rc::new(holm_cli::term::console_owner),
    };
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let code = holm_cli::run(inv, &env, &mut RealTerminal, &mut out, &mut err);
    if out.flush().is_err() {
        return ExitCode::FAILURE;
    }
    code
}
