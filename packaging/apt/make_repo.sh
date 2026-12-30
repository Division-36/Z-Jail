#!/bin/bash
# Build an apt repository tree (pool/ + dists/stable/) from a built .deb.
#
# Usage: packaging/apt/make_repo.sh <deb> [outdir]
# Signing: set APT_SIGN=1 to sign Release with the key in APT_GPG_KEY
# (default: the maintainer's archive key). Without it the script prints
# the two gpg commands to run by hand.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
VERSION=$(cat "$REPO/VERSION")
DEB=${1:?usage: make_repo.sh <deb> [outdir]}
OUT=${2:-$REPO/_dist/apt-repo}
SUITE=stable
COMPONENT=main
ARCH=amd64
KEYID=${APT_GPG_KEY:-EE312DB36D291264CFA633D88425CD491504A21A}
POOL="$OUT/pool/$COMPONENT/z/zjail"
DIST="$OUT/dists/$SUITE"
BINDIR="$DIST/$COMPONENT/binary-$ARCH"

mkdir -p "$POOL" "$BINDIR"
cp "$DEB" "$POOL/"
(cd "$OUT" && dpkg-scanpackages pool/$COMPONENT /dev/null > "$BINDIR/Packages")
gzip -9n -c "$BINDIR/Packages" > "$BINDIR/Packages.gz"

# Release file with per-file hashes, in apt's expected format.
hash_block() { # tool, label
    local tool=$1 label=$2
    echo "$label:"
    (cd "$DIST" && find . -type f ! -name 'Release*' ! -name 'InRelease' \
        ! -name 'Release.gpg' | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do
        local h
        h=$($tool "$f")
        printf ' %s %16s %s\n' "${h%% *}" "$(stat -c %s "$f")" "$f"
    done)
}
{
    echo "Origin: Z-Jail"
    echo "Label: Z-Jail"
    echo "Suite: $SUITE"
    echo "Codename: $SUITE"
    echo "Architectures: $ARCH"
    echo "Components: $COMPONENT"
    echo "Description: Z-Jail apt repository (static-PIE musl binary)"
    echo "Date: $(date -u '+%a, %d %b %Y %H:%M:%S UTC')"
    hash_block md5sum MD5Sum
    hash_block sha1sum SHA1
    hash_block sha256sum SHA256
} > "$DIST/Release"

# Public keyring users import with signed-by.
if gpg --list-keys "$KEYID" >/dev/null 2>&1; then
    gpg --export --armor "$KEYID" > "$OUT/z-jail-archive-keyring.asc"
fi

if [ "${APT_SIGN:-0}" = "1" ]; then
    (cd "$DIST"
     gpg --batch --yes --clearsign -u "$KEYID" -o InRelease Release
     gpg --batch --yes --detach-sign --armor -u "$KEYID" -o Release.gpg Release)
    echo "signed: $DIST/InRelease $DIST/Release.gpg"
else
    echo "unsigned. To sign (needs the private key, interactive):"
    echo "  cd $DIST"
    echo "  gpg --clearsign -u $KEYID -o InRelease Release"
    echo "  gpg --detach-sign --armor -u $KEYID -o Release.gpg Release"
fi
echo "apt repo tree: $OUT"
find "$OUT" -type f | sort
