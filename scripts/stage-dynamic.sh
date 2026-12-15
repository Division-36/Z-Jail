#!/bin/bash
# stage-dynamic.sh <binary> <root-dir>
#
# Copy <binary> into <root-dir>/bin/ along with its ELF interpreter (ld.so)
# and the shared libraries reported by ldd, preserving their host paths
# inside the root. This prepares a rootfs for running a dynamically linked
# target under:  z_jail --root=<root-dir> --dynamic -- bin/<binary>
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <binary> <root-dir>" >&2
    exit 2
fi

BIN=$1
ROOT=$2

if [ ! -f "$BIN" ]; then
    echo "stage-dynamic: no such file: $BIN" >&2
    exit 1
fi

copy_preserving_path() {
    local src=$1 dir
    [ -n "$src" ] || return 0
    dir=$(dirname "$src")
    mkdir -p "$ROOT$dir"
    cp -L "$src" "$ROOT$dir/"
}

mkdir -p "$ROOT/bin"
cp -L "$BIN" "$ROOT/bin/"

interp=$(readelf -l "$BIN" 2>/dev/null | grep interpreter | sed 's/.*: //;s/]//' || true)
libs=$(ldd "$BIN" 2>/dev/null | grep -E '=> /' | awk '{print $3}' || true)

copy_preserving_path "$interp"
for lib in $libs; do
    copy_preserving_path "$lib"
done

echo "Staged $BIN (+ interpreter/libs) into $ROOT"
