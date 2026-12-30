#!/bin/bash
# Example: the guest network is isolated by default.
# z_jail always creates a fresh network namespace (CLONE_NEWNET); there is
# intentionally no flag to share the host network. The guest sees only its
# own loopback, so outbound connections fail. This runs the static hello
# payload to show the sandbox works; add a static network tool (for example
# a static busybox) to the rootfs to observe the blocked connections.
set -euo pipefail
cd "$(dirname "$0")/.."
make -C tests setup >/dev/null 2>&1
./z_jail --root=tests/build/roots/hello --seccomp-enforce -- bin/hello_static
