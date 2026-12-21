#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
make -C tests setup 2>/dev/null
./z_jail --root=tests/build/roots/hello --seccomp-enforce -- bin/hello_static
