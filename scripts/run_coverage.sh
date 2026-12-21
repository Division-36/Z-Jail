#!/bin/bash
# run_coverage.sh -- gated line-coverage measurement for the unit-testable
# core (util, audit, seccomp emitter).
#
# The integration suite is the gate on the normal binary (build workflow);
# it cannot run against a gcov-instrumented one: gcov replaces execve with
# __gcov_execve, which calls getpid() to name .gcda files, and getpid is
# blocked by the seccomp whitelist by design (the guest dies with SIGSYS).
# This script keeps a real coverage signal: it instruments exactly the
# sources the unit tests exercise, runs them, and fails when any measured
# file drops below COVERAGE_MIN (default 70 percent).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
MIN="${COVERAGE_MIN:-70}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

COV="-O0 -g --coverage -Iinclude"
for s in util audit log seccomp_bpf; do
    gcc $COV -c "src/$s.c" -o "$TMP/$s.o"
done
gcc $COV -o "$TMP/util_unit_test" tests/util_unit_test.c "$TMP/util.o"
gcc $COV -o "$TMP/audit_unit_test" tests/audit_unit_test.c "$TMP/audit.o" "$TMP/util.o" "$TMP/log.o"
gcc $COV -Wl,--wrap=prctl -o "$TMP/seccomp_emitter_test" tests/seccomp_emitter_test.c "$TMP/seccomp_bpf.o" "$TMP/log.o"
for t in util_unit_test audit_unit_test seccomp_emitter_test; do
    echo "--- $t ---"
    "$TMP/$t"
done

command -v gcov >/dev/null 2>&1 || { echo "coverage: gcov not found" >&2; exit 1; }
echo "--- line coverage (minimum ${MIN}%) ---"
status=0
for s in util audit seccomp_bpf; do
    pct="$(cd "$TMP" && gcov -o "$TMP" "$s.o" 2>/dev/null \
        | sed -n 's/^Lines executed:\([0-9.]*\)%.*/\1/p' | tail -1)"
    if [ -z "$pct" ]; then
        echo "  $s: NO DATA (test did not reach it?)"; status=1
    elif awk "BEGIN{exit !($pct < $MIN)}"; then
        echo "  $s: ${pct}% BELOW ${MIN}%"; status=1
    else
        echo "  $s: ${pct}% ok"
    fi
done
[ "$status" -eq 0 ] && echo "=== run_coverage: PASS ===" || echo "=== run_coverage: FAIL ==="
exit "$status"
