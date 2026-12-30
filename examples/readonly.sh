#!/bin/bash
# Example: run without seccomp enforcement (namespaces + rlimits only).
# This is the wider-compatibility mode; the syscall whitelist is off.
set -euo pipefail
cd "$(dirname "$0")/.."
make -C tests setup >/dev/null 2>&1
./z_jail --root=tests/build/roots/hello -- bin/hello_static
