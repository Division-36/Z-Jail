#!/bin/bash
# Every manifest that repeats the version must agree with the VERSION file.
# Run by `make check` (so the release workflow enforces it too).
set -e
cd "$(dirname "$0")/.."
V=$(cat VERSION)
fail=0

check() { # file, extended regex matching a line that contains the version
    local f=$1 re=$2 got
    got=$(grep -oE "$re" "$f" 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || true)
    if [ "$got" != "$V" ]; then
        echo "version mismatch: $f has '${got:-nothing}', want $V"
        fail=1
    fi
}

check pyproject.toml                 '^version = "[0-9.]+"'
check zjail/__init__.py              '^__version__ = "[0-9.]+"'
check lib/zjail.rb                  'VERSION = "[0-9.]+"'
check flake.nix                     'version = "[0-9.]+";'
check include/z_jail.h              'ZJAIL_VERSION +"[0-9.]+"'
check man/z_jail.1                  '"Z-Jail/[0-9.]+"'
check CITATION.cff                  '^version: [0-9.]+'
check packaging/arch/PKGBUILD       '^pkgver=[0-9.]+'
check packaging/alpine/APKBUILD     '^pkgver=[0-9.]+'
check packaging/fedora/zjail.spec   '^Version: +[0-9.]+'
check packaging/debian/control      '^Version: [0-9.]+'
check packaging/brew/zjail.rb       'Z-Jail/[0-9.]+'

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "version manifests OK ($V)"
