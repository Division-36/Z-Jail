#!/bin/bash
# Create a minimal rootfs from one static binary and run it.
# A dynamically linked binary copied alone (e.g. /usr/bin/echo) fails:
# its loader and libc are missing from the rootfs.
set -euo pipefail
cd "$(dirname "$0")/.."
make -C tests setup >/dev/null 2>&1
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
mkdir -p "$ROOT/bin"
# The sandbox drops capabilities (and may drop uid); a 0700 mktemp root
# would make execve fail with EACCES, so make the tree traversable.
chmod 755 "$ROOT" "$ROOT/bin"
cp tests/build/hello_static "$ROOT/bin/hello"
chmod 755 "$ROOT/bin/hello"
./z_jail --root="$ROOT" --seccomp-enforce -- bin/hello
