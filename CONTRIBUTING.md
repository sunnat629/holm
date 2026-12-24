# Contributing

Thanks for helping. Holm is a security tool, so some rules are strict.

## Build and test

You can work on Holm from a Mac, Windows or Linux. The [README](README.md#build-it-yourself)
lists the tools to install. rustup fetches the pinned Rust version on the first build.

Before every push, on any system:

```sh
cargo fmt --all --check
```

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
```

```sh
cargo test --workspace --locked
```

The tests need no screen, network, real clipboard or real vault. They use made-up secrets in
temporary folders.

### The full check: our own CI

Holm does not depend on GitHub Actions. One script is the CI and the merge gate, on your own
machine. Linux is the best place for it, because there it covers all three systems: it runs
every test on Linux and as Windows programs (through Wine), and it compiles and lints the Mac
code. It also runs the supply-chain checks (cargo-deny, cargo-audit, cargo-vet), a libsodium
cross-check, an old-version check and a short fuzz run.

Once, on Ubuntu or Debian, to install the tools:

```sh
bash scripts/ci-setup-linux.sh
```

Then, after each commit:

```sh
bash scripts/ci-local.sh
```

It needs a clean working tree, so commit first. It stops at the first problem. A pass ends
with a line that starts `ALL GATES PASSED`; paste it into your pull request. The full output
is in `target/ci/`, one file per commit. Allow about half an hour and 30 GB of disk.

It also runs on a Mac, where it checks the Mac only, plus the app bundle and the timing
budgets, which nothing else can. A maintainer runs it there before a release.

To check your setup without running anything, use `bash scripts/ci-local.sh --preflight`. The
workflows in `.github/workflows/` run by hand only and are not needed.

### Test the other systems

Code for one system lives in `holm-platform`, in files named after it: `win32.rs` and
`window_windows.rs`, `window_linux.rs`, and `window.rs` for the Mac. When you touch one, build
and test there. Say in the pull request which systems you tried.

No Windows PC? After `ci-setup-linux.sh`, this runs only the Windows tests on Linux:

```sh
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER="$PWD/scripts/lib/wine-runner.sh" cargo test --workspace --locked --target x86_64-pc-windows-gnu
```

Wine is close, not equal. Sleep, the lock screen, capture hiding and file access lists need a
real Windows PC.

## Dev unlock (debug builds only)

To skip typing the master password while developing the GUI, set `HOLM_DEV_PASSWORD` and
build with the `dev-unlock` feature:

```sh
HOLM_DEV_PASSWORD=... cargo run -p holm-gui --features dev-unlock -- --vault /tmp/dev/holm.vault
```

- Use it only with a throwaway test vault, never with your real master password.
  Environment variables are visible to other processes of your user and can end up in
  your shell history.
- It unlocks an existing vault, once per start. A wrong password or a later lock does not
  try again, and with no vault the create screen shows as usual.
- Release builds refuse the feature (a `compile_error!`), and `scripts/ci-local.sh` greps
  the release binary to check the variable name is not in it.

## Releases

Maintainers only. `scripts/release-macos.sh` builds, signs, notarises and staples
`target/release-macos/Holm-<version>.dmg`. The version comes from the one `version` line in
the workspace `Cargo.toml`.

One-time setup on the release Mac:

1. The Account Holder creates the signing certificate in Xcode: Settings > Accounts >
   Manage Certificates > + > Developer ID Application. The App Store Connect API cannot.
2. Store the notary credentials in the keychain from an App Store Connect API key. Read the
   values from files or the environment; never paste them into a shared terminal or a log:
   `xcrun notarytool store-credentials holm-notary --key <AuthKey .p8> --key-id <id> --issuer <issuer>`.

Each release:

1. Bump `version` in `Cargo.toml` (and the internal `holm-*` versions next to it), update the
   lockfiles in `Cargo.lock`, `oracle/` and `fuzz/`, and run `bash scripts/ci-local.sh`.
2. Run `scripts/release-macos.sh --preflight`, then `scripts/release-macos.sh`.
3. The script signs with the hardened runtime and a secure timestamp, with no entitlements,
   waits for notarisation, staples the ticket and checks the DMG and the app with `codesign`
   and `spctl`. It stops at the first failure and never signs ad-hoc instead.
4. Publish the DMG together with its `.sha256` file.

## Pull requests

- Keep each pull request small and about one topic.
- Add or update tests with every change.
- Run `bash scripts/ci-local.sh` before you push.
- Explain in the pull request why any new dependency is needed.
- Open an issue first for anything bigger than a small fix, so we can agree on the approach.
- Add a line to `CHANGELOG.md` under `[Unreleased]` when a user would notice the change.
- Changes to the file format or the cryptography also need an entry in `docs/DECISIONS.md`
  and `docs/CRYPTO.md`.
- Never put secrets, real vault files, email addresses or personal paths in code, tests,
  logs or screenshots.

Maintainers review every pull request. Changes that touch crypto, the file format, passwords
or `unsafe` get a closer security review. Nits do not block a merge.

## Security rules

- No new network code. Holm stays offline.
- No `unsafe` code, except in four files of `crates/holm-platform/src`: `win32.rs`,
  `window.rs` (Mac), `window_linux.rs` and `zeroing_alloc.rs`. The test-only FFI in `oracle/`
  is the other exception, and it never ships.
- Secrets live in wiping types (`zeroize`).
- Never log secrets, including in errors, panic messages and `Debug` output.
- Every security claim needs a test, or must be written down as a limit.
- New dependencies need a cargo-vet entry.
- Do not write your own cryptography. Use the RustCrypto primitives already chosen.
- Never put real passwords or keys in tests, examples or issues.

## Good first issues

Look for issues labelled [good first issue](https://github.com/sunnat629/holm/labels/good%20first%20issue).

## Licence

By contributing you agree your work is licensed under MIT OR Apache-2.0, like the rest of the project.

## Security problems

Do not file them as issues. Report them privately, as [SECURITY.md](SECURITY.md) explains.

## Conduct

Be kind. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
