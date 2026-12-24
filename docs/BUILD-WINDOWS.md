# Holm on Windows

Holm's window and the `holm` command both run on Windows 10 and 11. This is new: the tests
pass, but it has had little use on real Windows PCs. Start with a throwaway test vault, and
keep a backup of anything real.

There is no ready-made download yet, so you build it once.

## What you need

1. **Visual Studio Build Tools**, from <https://visualstudio.microsoft.com/downloads/>, with
   **Desktop development with C++** ticked. Rust uses its linker.
2. **rustup**, from <https://rustup.rs>. It fetches the right Rust version on the first build.
3. **Git**, from <https://git-scm.com>.

## Build

In PowerShell:

```powershell
git clone https://github.com/sunnat629/holm.git
```

```powershell
cd holm
```

```powershell
cargo build --release --locked -p holm-gui -p holm-cli
```

You now have two programs in `target\release`:

- `holm-gui.exe`, the app. Double-click it.
- `holm.exe`, the command.

You can copy them to any folder. To keep the app at hand, right-click its taskbar button and
choose to pin it. The programs are not signed, so Windows may warn when you copy them to
another PC.

## Try it safely

This uses a test vault, not your real one:

```powershell
.\target\release\holm-gui.exe --vault "$env:TEMP\holm-test\test.vault"
```

Then check:

1. Make a vault, add a login, lock and unlock.
2. Copy a password. It leaves the clipboard after the time in **Settings**, and it is not in
   the clipboard history (Windows key and V).
3. Minimise the window, then open it again. It is locked.
4. Unlock, then lock Windows (Windows key and L) and sign in again. Holm is locked.
5. Import a small made-up CSV file, export it, then delete the export.

## Where things are

The vault is `%LOCALAPPDATA%\Holm\holm.vault`. Holm sets the access list on its folder and its
files so that only you and the Windows system account can open them. Settings live inside the
vault, and the screenshot switch in a small file next to it. To remove Holm, delete the two
programs. Delete the `Holm` folder only if you want the vault gone too.

## If something goes wrong

- **The window does not open.** Holm draws with OpenGL. Install the graphics driver from the
  maker of your PC or graphics card. Over Remote Desktop and in some virtual machines there
  is no OpenGL; use `holm.exe` there.
- **`link.exe` not found while building.** The C++ tools from step 1 are missing.
- **"Another program may be using the file."** A virus scanner or a sync program had the vault
  open. Wait a moment and save again.
- **Anything else.** Open an [issue](https://github.com/sunnat629/holm/issues) with the first
  lines of the error and a screenshot of a test vault. Never a real vault, password or export.

## Known limits

- The two programs are not signed.
- Hiding the window from screenshots is best effort. Before Windows 10 version 2004 captures
  show a black box in its place.
- A window that is stopped by force (Task Manager) cannot clear the clipboard first.
- Administrators of the PC can always take over your files. The vault is encrypted, so they
  still need the master password.

## Tests

```powershell
cargo test --workspace --locked
```

[CONTRIBUTING.md](../CONTRIBUTING.md) explains the other checks, and how to build and test the
Windows version from Linux.
