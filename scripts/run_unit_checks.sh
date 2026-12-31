#!/bin/bash
# run_unit_checks.sh — external verification layer for Z-Jail.
#
# Strict (failure exits nonzero):
#   1. unit/standalone test binaries (normal build)
#   2. the same binaries rebuilt with ASan+UBSan
# Advisory (reported, never fails the run):
#   3. GCC -fanalyzer over the core sources
#   4. gcov line coverage for util/audit/seccomp emitter
#   5. hardening review of ./z_jail via readelf
#
# Run from anywhere; needs gcc/make and (optionally) gcov/readelf.
# No network access required.

# ### Checked by Devi! ### #

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "=== [1/5] build + run unit tests ==="
make -C tests util_unit_test audit_unit_test seccomp_emitter_test \
    seccomp_filter_test blake2b_known gen_profile_test >/dev/null
for t in util_unit_test audit_unit_test seccomp_emitter_test seccomp_filter_test blake2b_known gen_profile_test; do
    echo "--- $t ---"
    "./tests/build/$t"
done

echo "=== [2/5] ASan+UBSan rebuild + run ==="
# NOTE: seccomp_filter_test is intentionally NOT sanitizer-built: it installs
# the real filter in children, and the ASan runtime itself needs syscalls
# outside the whitelist (its normal-build run in [1/5] is the gate).
SAN="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Iinclude"
gcc $SAN -o "$TMP/blake2b_known_san" tests/blake2b_known.c src/util.c
gcc $SAN -o "$TMP/util_unit_test_san" tests/util_unit_test.c src/util.c
gcc $SAN -o "$TMP/audit_unit_test_san" tests/audit_unit_test.c src/audit.c src/util.c src/log.c
gcc $SAN -Wl,--wrap=prctl -o "$TMP/seccomp_emitter_test_san" tests/seccomp_emitter_test.c src/seccomp_bpf.c src/log.c
for t in blake2b_known_san util_unit_test_san audit_unit_test_san seccomp_emitter_test_san; do
    echo "--- $t ---"
    "$TMP/$t"
done

echo "=== [3/5] GCC -fanalyzer (advisory) ==="
mkdir -p "$TMP/an"
for src in src/*.c; do
    obj="$TMP/an/$(basename "$src" .c).o"
    gcc -fanalyzer -O2 -Wall -Wextra -Iinclude -c "$src" -o "$obj" 2>&1 \
        | sed -n 's/^/analyzer: /p' || true
done
echo "analyzer pass done (findings above are advisory)"

echo "=== [4/5] gcov coverage (advisory) ==="
mkdir -p "$TMP/cov"
COV="-O0 -g --coverage -Iinclude"
for s in util audit log seccomp_bpf; do
    gcc $COV -c "src/$s.c" -o "$TMP/cov/$s.o"
done
gcc $COV -o "$TMP/cov/util_unit_test" tests/util_unit_test.c "$TMP/cov/util.o"
gcc $COV -o "$TMP/cov/audit_unit_test" tests/audit_unit_test.c "$TMP/cov/audit.o" "$TMP/cov/util.o" "$TMP/cov/log.o"
gcc $COV -Wl,--wrap=prctl -o "$TMP/cov/seccomp_emitter_test" tests/seccomp_emitter_test.c "$TMP/cov/seccomp_bpf.o" "$TMP/cov/log.o"
"$TMP/cov/util_unit_test" >/dev/null
"$TMP/cov/audit_unit_test" >/dev/null
"$TMP/cov/seccomp_emitter_test" >/dev/null
if command -v gcov >/dev/null 2>&1; then
    (cd "$TMP/cov" && gcov -o "$TMP/cov" util.o audit.o seccomp_bpf.o 2>/dev/null \
        | grep -E '^File|Lines executed' || true)
else
    echo "gcov not available, coverage skipped"
fi

echo "=== [5/5] hardening review of ./z_jail (advisory) ==="
if [ ! -x ./z_jail ]; then make >/dev/null; fi
if command -v readelf >/dev/null 2>&1; then
    readelf -h ./z_jail | grep -E 'Type:|Machine:' || true
    readelf -lW ./z_jail | grep -E 'GNU_RELRO|GNU_STACK' || true
    printf 'stack_chk symbols: '
    readelf -sW ./z_jail 2>/dev/null | grep -c '__stack_chk_fail' || true
else
    echo "readelf not available, hardening review skipped"
fi

echo "=== run_unit_checks: PASS ==="
