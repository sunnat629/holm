#!/usr/bin/env bash
# Builds Holm and installs it for this user only: the window app in the app menu, and the
# `holm` command. No root. `--uninstall` removes the four files again. Neither one touches
# a vault.
set -euo pipefail
cd "$(dirname "$0")/.."

[ "$(uname -s)" = "Linux" ] || { echo "Linux only. See README.md for other systems." >&2; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Run this as yourself, not as root." >&2; exit 1; }

bin="$HOME/.local/bin"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
entry="$data/applications/holm.desktop"
icon="$data/icons/hicolor/256x256/apps/holm.png"

case "${1:-}" in
  "") ;;
  --uninstall)
    rm -f -- "$bin/holm" "$bin/holm-gui" "$entry" "$icon"
    echo "Holm is removed. Your vault is still in $data/Holm."
    exit 0
    ;;
  *) echo "Usage: scripts/install-linux.sh [--uninstall]" >&2; exit 2 ;;
esac

cargo build --release --locked -p holm-gui -p holm-cli
target="${CARGO_TARGET_DIR:-target}"
install -Dm755 "$target/release/holm" "$bin/holm"
install -Dm755 "$target/release/holm-gui" "$bin/holm-gui"
install -Dm644 packaging/holm-icon-256.png "$icon"
mkdir -p "$(dirname "$entry")"
# The full path, quoted as the desktop entry format asks: menus do not search ~/.local/bin.
awk -v bin="$bin" '{ i = index($0, "@BIN@"); if (i) $0 = "Exec=\"" bin substr($0, i + 5) "\""; print }' \
  packaging/linux/holm.desktop > "$entry"
echo "Holm is installed. Open it from your app menu, or run: $bin/holm-gui"
case ":$PATH:" in
  *":$bin:"*) ;;
  *) echo "To use the holm command, add $bin to your PATH." ;;
esac
