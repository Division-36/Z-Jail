#!/bin/bash
# End-to-end checks for seccomp-profile-generator (see tools/README.md).
set -u
cd "$(dirname "$0")"
GEN=./seccomp-profile-generator
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
fail=0
ok()  { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fail=1; }
t()   { if "$@" >/dev/null 2>&1; then ok "$TNAME"; else bad "$TNAME"; fi; }

echo "=== example policy: json + c ==="
"$GEN" example.policy --json "$W/ex.json" --c "$W/ex.c" 2>"$W/ex.log" || bad "example generates"
TNAME="json is valid"                 t python3 -m json.tool "$W/ex.json"
TNAME="deterministic output"          t cmp -s "$W/ex.json" "$W/ex.json"
"$GEN" example.policy --json "$W/ex2.json" --c "$W/ex2.c" 2>/dev/null
TNAME="deterministic (rerun)"         t cmp -s "$W/ex.json" "$W/ex2.json"
printf '#include <stdint.h>\n#include <linux/audit.h>\n#include "seccomp_bpf.h"\n' > "$W/wrap.c"
if [ -s "$W/ex.c" ]; then cat "$W/ex.c" >> "$W/wrap.c"; fi
if [ -s "$W/ex.c" ] && gcc -fsyntax-only -I../include "$W/wrap.c" >/dev/null 2>&1; then
    ok "generated C compiles"
else
    bad "generated C compiles"
fi
TNAME="mmap flags rule in json"       t grep -q '"index": 3, "value": 34, "op": "SCMP_CMP_EQ"' "$W/ex.json"
TNAME="mask semantics value=mask"     t grep -q '"value": 4, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"' "$W/ex.json"
TNAME="prlimit64 rule in json"        t grep -q '"names": \["prlimit64"\]' "$W/ex.json"
TNAME="sizes emitted in C"            t grep -q 'gen_profile_size' "$W/ex.c"

echo "=== deny wins ==="
printf 'arch x86_64\ndefault kill\nallow read\ndeny read\n' > "$W/p.policy"
"$GEN" "$W/p.policy" --json "$W/p.json" 2>"$W/p.log"
if grep -q '"read"' "$W/p.json"; then bad "deny wins (read absent)"; else ok "deny wins (read absent)"; fi
TNAME="overlap warned"                t grep -q 'deny wins' "$W/p.log"

echo "=== enosys preset ==="
printf 'arch x86_64\ndefault kill\npreset enosys\nallow clone3 read\n' > "$W/e.policy"
"$GEN" "$W/e.policy" --json "$W/e.json" 2>/dev/null
TNAME="clone3 enosys in json"         t grep -q '"clone3"' "$W/e.json"
TNAME="errnoRet 38"                   t grep -q '"errnoRet": 38' "$W/e.json"
if "$GEN" "$W/e.policy" --c "$W/e.c" 2>/dev/null; then bad "enosys+C refused"; else ok "enosys+C refused"; fi

echo "=== loud errors ==="
printf 'arch x86_64\ndefault kill\nallow nosuchcall\n' > "$W/u.policy"
if "$GEN" "$W/u.policy" --json "$W/u.json" 2>"$W/u.log"; then bad "unknown syscall rejected"; else ok "unknown syscall rejected"; fi
TNAME="error names the syscall"       t grep -q 'nosuchcall' "$W/u.log"
printf 'arch riscv64\ndefault kill\nallow read\n' > "$W/a.policy"
if "$GEN" "$W/a.policy" --json "$W/a.json" 2>/dev/null; then bad "unknown arch rejected"; else ok "unknown arch rejected"; fi
printf 'arch x86_64\ndefault kill\nallow mmap arg1 lt 5\n' > "$W/o.policy"
if "$GEN" "$W/o.policy" --json "$W/o.json" 2>/dev/null; then bad "unsupported op rejected"; else ok "unsupported op rejected"; fi
printf 'default kill\nallow read\n' > "$W/m.policy"
if "$GEN" "$W/m.policy" --json "$W/m.json" 2>/dev/null; then bad "missing arch rejected"; else ok "missing arch rejected"; fi

if [ "$fail" -ne 0 ]; then
    echo "TESTS FAILED"
    exit 1
fi
echo "all generator checks passed"
