#!/bin/bash
# Set up dynamic test roots via the shared staging helper.
# Run after `make all` from tests/ directory.
set -e
SELF="$(cd "$(dirname "$0")"&&pwd)"
cd "$SELF"

setup_root() {
    local root="$1" binary="$2"
    bash "$SELF/../scripts/stage-dynamic.sh" "$SELF/build/$binary" "$SELF/build/roots/$root" >/dev/null
}

setup_root hello_dynamic hello_dynamic
setup_root fd_inh payload_fd_inherited_read_dyn
setup_root dynchain hello_dynamic
setup_root dyn_nolibc hello_dynamic
find "$SELF/build/roots/dyn_nolibc" -name 'libc.so.6' -delete
setup_root dynreaddir payload_readdir
setup_root dynclosefrom payload_closefrom
setup_root dynopenat2 payload_openat2
setup_root dyncpp payload_cpp
setup_root dynthread payload_pthread
setup_root dyndlopen payload_dlopen
libm=$(ldconfig -p 2>/dev/null | awk '/libm\.so\.6/{print $NF; exit}')
if [ -n "$libm" ]; then
    d=$(dirname "$libm")
    mkdir -p "$SELF/build/roots/dyndlopen$d"
    cp -L "$libm" "$SELF/build/roots/dyndlopen$d/"
fi
echo "  Dynamic test roots set up."
