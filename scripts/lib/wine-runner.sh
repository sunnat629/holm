#!/usr/bin/env bash
# Runs one Windows test program under Wine, for scripts/ci-local.sh. Wine keeps its
# pretend Windows disk in target/wine, away from any Wine setup of yours.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd -P)"
mkdir -p "$root/target"
# Wine 9 crashes on some TMPDIR values, and the programs must not open a screen.
unset TMPDIR DISPLAY WAYLAND_DISPLAY
export WINEPREFIX="$root/target/wine" WINEDEBUG=-all WINEDLLOVERRIDES="mscoree=;mshtml="
exec wine "$@"
