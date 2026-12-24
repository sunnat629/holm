# Holm

Holm is an offline password vault for Mac, Windows and Linux, written in Rust. Your secrets live in one encrypted file on your own computer. There is no account, no cloud and no network code.

> **Holm is young software.** It has not had an outside audit yet. Keep a second copy of anything you cannot lose, and read the [threat model](docs/THREAT-MODEL.md) before you trust it.

## What it stores

| Item | Holds |
|---|---|
| Login | Username, password, web addresses, notes |
| Secure note | Free text |
| Crypto address | Chain, address, memo, notes |
| Recovery phrase | A seed phrase or recovery codes, notes |

Every item can carry up to ten custom fields (text, secret, multiline secret, date or recovery codes) and a category. You can mark favourites, search, filter, sort, and move items to the Trash and back.

## Features

- Desktop app and command-line tool (`holm`), both on the same vault file. The same file opens on Mac, Windows and Linux.
- Password, passphrase and username generator.
- Copy a password and Holm clears the clipboard after a set time.
- Auto-lock when idle, on minimise, on sleep, on screen lock and on logout.
- Expiry reminders on custom fields, such as a card or a certificate date.
- Import from CSV or JSON. Export to CSV or JSON, or make an encrypted backup. Plain exports are unencrypted and Holm warns you before it writes one.
- Optional: hide the window from screenshots and screen sharing (off by default, best effort).
- Secrets are decrypted one item at a time, only when you show or copy them.

## Get Holm

| System | How to get it | State |
|---|---|---|
| Mac | Download the DMG, or build it | Released for Apple silicon |
| Windows 10 and 11 | Build it (below) | New. Try it with a test vault first |
| Linux | Build it (below) | New. Try it with a test vault first |

**Mac download.** Get `Holm-<version>.dmg` from the [Releases](https://github.com/sunnat629/holm/releases) page, open it and drag Holm to Applications. Check the SHA-256 that sits next to the download. If a release has no DMG yet, build Holm yourself.

There is no ready-made Windows or Linux download yet.

## Use Holm

1. Open Holm and choose a master password. The strength meter shows how it holds up. **If you forget it, nobody can recover your vault, including us.**
2. Press **New** to add a login, note, crypto address or recovery phrase.
3. Click an item to see it. Passwords stay hidden until you show or copy them. A copied password is cleared from the clipboard after a short time.
4. Press **Lock** when you leave. Holm also locks by itself when you minimise it, when the computer sleeps or its screen locks, and when you have not used it for a while.
5. Open **Settings** for backup, import, export, the automatic lock and your master password.

Make a backup now and then (**Settings**, then **Back up**) and keep it on another disk.

### Where your vault is

| System | File |
|---|---|
| Mac | `~/Library/Application Support/Holm/holm.vault` |
| Windows | `%LOCALAPPDATA%\Holm\holm.vault` |
| Linux | `~/.local/share/Holm/holm.vault` |

To move to another computer: make a backup on the old one. On the new one, open Holm once so it makes its folder, close it, and put the backup there with the name `holm.vault`.

### From a terminal

```sh
holm init                                    # make a vault
holm add login --title "Example" --generate  # add a login with a generated password
holm list --search example                   # find it
holm get 1a2b3c --copy password              # copy the password, then it is cleared
holm shell                                   # unlock once, run many commands
```

`holm --help` lists everything. `--vault PATH` points the app or the command at another file.

### What differs per system

| | Mac | Windows | Linux |
|---|---|---|---|
| Locks on minimise, sleep and screen lock | Yes | Yes | Yes, on desktops that announce it (GNOME, KDE and most others) |
| Hides the window from screenshots (optional, best effort) | Partly | Yes, best on Windows 10 version 2004 or newer | No |
| Asks clipboard history not to keep a copied password | Yes | Yes | Yes, for managers that respect it |
| Window needs | macOS | A graphics driver with OpenGL | X11, or a Wayland desktop with XWayland (the usual setup) |

## Build it yourself

You need [Git](https://git-scm.com) and [rustup](https://rustup.rs). rustup fetches the right Rust version on the first build. The first build takes a few minutes.

**1. Get the tools for your system**

- **Mac:** run `xcode-select --install`.
- **Windows:** install [Visual Studio Build Tools](https://visualstudio.microsoft.com/downloads/) with **Desktop development with C++**. More help: [Holm on Windows](docs/BUILD-WINDOWS.md).
- **Linux:** install a C compiler. On Ubuntu or Debian: `sudo apt install build-essential git`. On Fedora: `sudo dnf install gcc git`.

**2. Get the code** (the same on every system)

```sh
git clone https://github.com/sunnat629/holm.git
```

```sh
cd holm
```

**3. Build and install**

Mac, makes `target/bundle/Holm.app` for this Mac:

```sh
scripts/bundle-macos.sh
```

Linux, adds Holm to your app menu and the `holm` command, for you only. `--uninstall` takes it out again and leaves your vault alone:

```sh
scripts/install-linux.sh
```

Windows, makes `holm-gui.exe` (the app) and `holm.exe` (the command) in `target\release`:

```sh
cargo build --release --locked -p holm-gui -p holm-cli
```

**Just want to try it?** This starts the app on a throwaway vault, on any system:

```sh
cargo run --release --locked -p holm-gui -- --vault target/holm-test/test.vault
```

## Upgrading from an older Holm

Holm 0.5.0 stores each secret in its own record (vault format 2). A vault from 0.1.x moves to the new format on its first save, and Holm keeps a backup copy next to it. **Older Holm versions cannot open a format 2 vault.** They show "This file isn't a Holm vault, or it is damaged." and leave the file alone. See the [changelog](CHANGELOG.md) for how to go back.

## Learn how it works

- [Architecture](docs/ARCHITECTURE.md): the crates, where secrets live in memory, and how a change reaches the disk.
- [How encryption works](docs/HOW-ENCRYPTION-WORKS.md): from master password to bytes on disk, and what Holm does not protect against.
- [The file format](docs/FILE-FORMAT.md): the vault file byte by byte, and the v1 to v2 migration.
- [Learn Rust with Holm](docs/learn/README.md): a lesson-by-lesson course built on this code.

## Security

- Argon2id turns your master password into a key. XChaCha20-Poly1305 encrypts the vault and authenticates every header field.
- Heap blocks are zeroed on free (not stack, window system or GPU memory). Core dumps are off, and the lock clears window state.
- `unsafe` code is forbidden in the crypto and core crates. The platform crate keeps a few reviewed blocks for the calls into each operating system and for the wiping allocator.
- `scripts/ci-local.sh` runs the dependency audits (cargo-deny, cargo-audit, cargo-vet), a short fuzz run and the benchmark gates. Mutation testing, the SBOM, the reproducible-build check and long fuzz runs have their own scripts and notes in `docs/DECISIONS.md` (Phase C).

Read [docs/CRYPTO.md](docs/CRYPTO.md) for how the file is built and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for what Holm does and does not defend against. To report a vulnerability, follow [SECURITY.md](SECURITY.md).

## Contribute

Bug reports, ideas and pull requests are welcome. You do not need a Mac: everything but the Mac bundle builds and tests on Windows and Linux too.

1. For anything bigger than a small fix, open an [issue](https://github.com/sunnat629/holm/issues) first so we agree on the plan. Never put a real password or vault in it.
2. Fork the repository, make a branch, and change one thing at a time. Add a test with it.
3. Run the quick checks:

```sh
cargo fmt --all --check
```

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
```

```sh
cargo test --workspace --locked
```

4. Open a pull request and say what changed and why.

[CONTRIBUTING.md](CONTRIBUTING.md) has the security rules and our own CI: one script that checks all three systems on a Linux machine, with no GitHub Actions. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). Found a security problem? Follow [SECURITY.md](SECURITY.md), not a public issue.

New to Rust? [Learn Rust with Holm](docs/learn/README.md) is a short course that uses this code.

## Roadmap

[docs/ROADMAP.md](docs/ROADMAP.md) lists what is done and what comes next: an independent audit, then ready-made Windows and Linux downloads. Mobile comes later.

## Licence

Dual licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
