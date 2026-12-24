# holm-gui

Holm's desktop app for Mac, Windows and Linux, built on egui (eframe 0.37, `glow`
renderer). It holds the screens; the vault lives in `holm-core`, and everything that differs
per system lives in `holm-platform`.

The app reaches the vault only through `holm_core::Session<holm_platform::FsStore>`.
It never reads the vault file itself. Create and unlock run Argon2 on a worker thread
so the window keeps drawing.

## Run it

```sh
cargo run -p holm-gui --locked
```

The README at the top of the repository lists where the vault lives on each system. Holm
creates the `Holm` folder for this user only if it is missing, and on Mac and Linux refuses a
folder that group or others can write. Next to the vault sits `holm.lock`, an empty file that
stops a second Holm opening the same vault.

For manual testing, point it at another vault with `--vault`:

```sh
cargo run -p holm-gui --locked -- --vault "$(mktemp -d)/Holm/holm.vault"
```

The parent folder must exist; Holm creates only the last folder. Any other argument
prints the usage line and exits with code 2.

## Test it

```sh
cargo test -p holm-gui --locked
```

The tests run the whole app headless with `egui_kittest`, a fake clock, a fake
clipboard, a temporary vault and `KdfParams::FLOOR`. `tests/walking_skeleton.rs` is the
end-to-end flow and the on-disk check. One test for the Mac touches the real clipboard
and is ignored by default; run it by hand:

```sh
cargo test -p holm-gui --locked --test clipboard -- --ignored
```

It replaces what is on your clipboard. What a person must check on a real computer is in
[`docs/manual`](../../docs/manual) for the Mac and in
[`docs/BUILD-WINDOWS.md`](../../docs/BUILD-WINDOWS.md) for Windows.

## Known gaps

They are listed in [`docs/CRYPTO.md`](../../docs/CRYPTO.md),
[`docs/THREAT-MODEL.md`](../../docs/THREAT-MODEL.md) and
[`docs/tasks/BACKLOG.md`](../../docs/tasks/BACKLOG.md).
