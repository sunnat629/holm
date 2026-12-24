# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Holm runs on Windows and Linux, the window and the `holm` command both. That covers
  password entry without echo, owner-only files, clipboard clearing, keeping copied passwords
  out of clipboard history, native file dialogs, and locking on minimise, sleep and screen
  lock. It is new there: try it with a test vault first. See the README for how to build it
  and for what differs per system.
- For contributors: `scripts/ci-local.sh` checks Linux, Windows and Mac code on one Linux
  machine, with no GitHub Actions. `scripts/ci-setup-linux.sh` installs what it needs.
- `scripts/install-linux.sh` builds Holm and adds it to the app menu, for one user.
- A menu on the left: all items, favourites, each kind of item, Trash, the password
  generator, Settings and Lock.
- Typed changes are never lost by a click. Leaving a form with unsaved changes asks whether
  to save, discard or keep editing. This covers the Lock button too. An automatic lock still
  never waits; it warns first, and the unlock screen says when changes were discarded.
- Every kind of item can be edited in the window, with its notes, category, favourite mark
  and, for a login, any number of web addresses. Before, only logins could be edited there.
- Move to Trash with Undo, Restore, Delete forever and Empty Trash. Deleting for good asks
  first, and Enter never confirms it.
- A password generator, as its own page and inside the login form.
- Settings: automatic lock, clipboard clearing, lock on sleep, categories, and the master
  password. A less strict setting needs the master password.
- "Show while typing" under the notes in a form. Off by default; the notes hide again when
  the window loses focus, and when the form closes. While they show, a click or the arrow
  keys move the cursor, and typing, Delete and paste work there.
- Copy buttons for a login's username and web addresses.
- Keyboard: Cmd (Ctrl) with F, N, E, S, G and the comma.

### Changed

- New colours, spacing and text sizes, light and dark, as in the design notes.
- Save and Cancel stay in sight while a long form scrolls.
- Import, Export and Back up moved from the toolbar to Settings.
- The whole card in the list can be clicked, not only its title.

### Security

- Updated `rustix`, `serde_json` (tests only), `serde`, `pin-project-lite`, `async-executor`
  and `clipboard-win` for published advisories and withdrawn versions. The libsodium
  cross-check moved to a version without the old `zip` advisories.

### Fixed

- In `holm shell` on Windows a backslash in a path is an ordinary character. Before, it was
  dropped and the path was wrong.
- A change of an item and its custom fields is one save. Before, a disk error could keep the
  item and lose the fields.
- An open form with typed changes survives a failed retry, Empty Trash and a refused save.
- The result of a master password change is never lost: when the vault locks at that moment,
  the unlock screen says how it went.

## [0.5.0] - 2026-11-07

The first open-source release. Holm now keeps less secret data in memory, stores each secret
in its own sealed record, and ships the tooling that lets you check a build yourself.

### Read this before you upgrade

- **Older Holm versions cannot open a v2 vault.** When Holm 0.5.0 saves a vault made by an
  older version, it moves the file to format 2. Holm 0.1.x then shows "This file isn't a Holm
  vault, or it is damaged." and leaves the file unchanged. The file is fine.
- **Migration is automatic and keeps a backup.** On the first save, Holm writes the original
  file next to the vault as `<vault>.v1-<id>.bak`, then replaces it. After a later unlock Holm
  asks whether to delete the backup. It never deletes it without your yes.
- **To go back,** quit Holm, move the new vault aside, rename the `.bak` copy to the vault's
  name, and open it with the older Holm and your old password. Edits made after the move are
  not in the backup. See [the migration check](docs/manual/phase-b-migration-checklist.md).

### Added

- Phase A, memory hygiene: a global allocator that zeroes every block before it is freed,
  a lock that wipes all window state (text-edit history, scroll offsets, focus, cached
  images), and core dumps switched off at startup.
- Phase B, format v2: each item's secrets are sealed in a separate record. Holm decrypts on
  demand, so only the secret you show or copy is decrypted. The data key and the index
  (titles, usernames, URLs) stay in memory while the vault is unlocked, so a full memory dump
  of an unlocked Holm still exposes the vault. A v1 vault migrates on its first save and keeps
  a backup copy.
- Phase C, trust tooling: a reproducible-build check (`scripts/repro-check.sh`), an SBOM
  (`scripts/sbom.sh`, CycloneDX), long fuzz runs, a mutation-testing report, and benchmark
  gates in the local CI.

### Changed

- The Holm icon now stays in the Dock, and the app uses a new flat logo.
- The release profile uses fat LTO and strips symbols: `holm-gui` went from 8.64 MB to
  5.55 MB and `holm` from 2.35 MB to 1.89 MB.
- Unlock after key derivation is about 17% slower with format 2 (4.8 ms to 5.7 ms). The
  Argon2id step still dominates the wait.
- The README is rewritten for public readers.
- `SECURITY.md` now names GitHub private vulnerability reporting. `CONTRIBUTING.md` is
  updated, and there is a new code of conduct plus issue and pull request templates.

## [0.1.1] and earlier

The history of 0.1.0 and 0.1.1 was never written down here. The list below covers what they hold.

### Added
- Hide from screenshots: an optional setting that asks macOS to exclude the Holm window from
  screenshots and screen sharing. It is off by default and does not stop cameras or every
  capture tool.
- Cargo workspace with `holm-crypto`, `holm-core` and `holm-cli`.
- Open-source files, threat model and the first lesson of the Rust course.
- `holm-crypto`: XChaCha20-Poly1305 seal and open with non-reusable nonces, Argon2id key
  derivation, zeroizing secret types.
- `holm-core`: vault file format, header parser, key envelope (create, reseal, rekey, open),
  canonical padding and cost policy limits.
- Local CI (`scripts/ci-local.sh`) with cargo-deny, cargo-audit and cargo-vet supply-chain
  gates.
- Oracle (Argon2id cross-check against libsodium) and a fuzz workspace for the parser.
- `docs/CRYPTO.md`, the cryptography reference, and `docs/DECISIONS.md`.
- Rust lessons 00 to 08 under `docs/learn/`.
