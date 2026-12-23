#!/bin/bash
# Build a .deb of the current HEAD without touching the working tree:
# the sources are exported with git archive, built with musl, and staged
# into a FHS tree. The binary is static-PIE, so the package has no deps.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
VERSION=$(cat "$REPO/VERSION")
ARCH=amd64
OUT="$REPO/_dist/packages/zjail_${VERSION}-1_${ARCH}.deb"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

git -C "$REPO" archive HEAD | tar -x -C "$WORK"
cd "$WORK"
make -s STATIC=musl >/dev/null

ROOT="$WORK/debroot"
mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/bin" "$ROOT/usr/share/man/man1" \
  "$ROOT/usr/share/doc/zjail" \
  "$ROOT/usr/share/bash-completion/completions" \
  "$ROOT/usr/share/zsh/vendor-completions" \
  "$ROOT/usr/share/fish/vendor_completions.d"
install -m 755 z_jail "$ROOT/usr/bin/z_jail"
strip "$ROOT/usr/bin/z_jail"
gzip -9n -c man/z_jail.1 > "$ROOT/usr/share/man/man1/z_jail.1.gz"
install -m 644 completions/z_jail.bash "$ROOT/usr/share/bash-completion/completions/z_jail"
install -m 644 completions/z_jail.zsh "$ROOT/usr/share/zsh/vendor-completions/_z_jail"
install -m 644 completions/z_jail.fish "$ROOT/usr/share/fish/vendor_completions.d/z_jail.fish"
install -m 644 README.md "$ROOT/usr/share/doc/zjail/README.md"
install -m 644 LICENSE "$ROOT/usr/share/doc/zjail/copyright"
gzip -9n -c "$HERE/changelog" > "$ROOT/usr/share/doc/zjail/changelog.gz"

sed -e "s/^Version:.*/Version: ${VERSION}-1/" "$HERE/control" > "$ROOT/DEBIAN/control"
echo "Installed-Size: $(du -sk "$ROOT" | cut -f1)" >> "$ROOT/DEBIAN/control"

mkdir -p "$(dirname "$OUT")"
dpkg-deb --build --root-owner-group "$ROOT" "$OUT"
echo "$OUT"
