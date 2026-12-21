#!/bin/bash
set -euo pipefail
VERSION="${1:-v$(cat "$(dirname "$0")/../VERSION")}"
echo "Building $VERSION"
make clean && make
echo "Tagging $VERSION"
git tag -a "$VERSION" -m "Release $VERSION"
