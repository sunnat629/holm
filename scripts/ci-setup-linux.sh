#!/usr/bin/env bash
# Installs what scripts/ci-local.sh needs on Ubuntu or Debian. Safe to run again: what is
# there already is skipped. Uses sudo when you are not root.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v apt-get >/dev/null 2>&1; then
  echo "Ubuntu or Debian only. ci-local.sh names each tool it misses." >&2
  exit 1
fi
command -v rustup >/dev/null 2>&1 || { echo "Install rustup first: https://rustup.rs" >&2; exit 1; }

as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }
if ! command -v wine >/dev/null || ! command -v x86_64-w64-mingw32-gcc >/dev/null ||
  ! command -v dbus-run-session >/dev/null || ! command -v g++ >/dev/null; then
  as_root apt-get update -q
  as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
    build-essential python3 perl dbus wine wine64 mingw-w64
fi

# The pinned compiler from rust-toolchain.toml, with the other systems' standard libraries.
rustup show active-toolchain >/dev/null 2>&1 || rustup toolchain install
rustup target add aarch64-apple-darwin x86_64-pc-windows-gnu x86_64-pc-windows-msvc
nightly="$(sed -n 's/^FUZZ_NIGHTLY="\(.*\)"$/\1/p' scripts/ci-local.sh)"
rustup toolchain install "$nightly" --profile minimal

tool() { # name, version: the same versions ci-local.sh checks for
  case "$(cargo "$1" --version 2>/dev/null || true)" in
    *" $2") ;;
    *) cargo install --locked "cargo-$1" --version "$2" ;;
  esac
}
tool deny 0.20.2
tool audit 0.22.2
tool vet 0.10.2
tool fuzz 0.13.2
echo "Ready. Commit your work, then run: bash scripts/ci-local.sh"
