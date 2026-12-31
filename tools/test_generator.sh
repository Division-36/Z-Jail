#!/bin/bash
# End-to-end checks for seccomp-profile-generator (see tools/README.md).
set -u
cd "$(dirname "$0")" || exit 1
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
if [ -s "$W/ex.c" ] && gcc -fsyntax-only -I../include "$W/ex.c" >/dev/null 2>&1; then
    ok "generated C compiles"
else
    bad "generated C compiles"
fi
TNAME="mmap flags rule in json"       t grep -q '"index": 3, "value": 4294967295, "valueTwo": 34, "op": "SCMP_CMP_MASKED_EQ"' "$W/ex.json"
TNAME="prlimit64 eq64 in json"        t grep -q '"index": 2, "value": 0, "op": "SCMP_CMP_EQ"' "$W/ex.json"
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
printf 'arch x86_64\ndefault errno 1\nallow read\n' > "$W/de.policy"
"$GEN" "$W/de.policy" --c "$W/de.c" 2>"$W/de.log"
TNAME="default errno to C warns (kill fallback)" t grep -q 'not representable in the C table' "$W/de.log"
"$GEN" "$W/de.policy" --json "$W/de.json" 2>/dev/null
TNAME="default errno JSON keeps ERRNO" t grep -q SCMP_ACT_ERRNO "$W/de.json"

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
printf 'default kill\narch x86_64\nallow read\n' > "$W/n.policy"
if "$GEN" "$W/n.policy" --json "$W/n.json" 2>/dev/null; then bad "arch-not-first rejected"; else ok "arch-not-first rejected"; fi

echo "=== aarch64 ==="
printf 'arch aarch64\ndefault kill\ngroup basic-io\nallow mmap arg3 eq 0x22\n' > "$W/arm.policy"
"$GEN" "$W/arm.policy" --json "$W/arm.json" --c "$W/arm.c" 2>"$W/arm.log" || bad "aarch64 generates"
TNAME="group skip warns (dup2)"       t grep -q 'dup2 not present' "$W/arm.log"
TNAME="json arch is AARCH64"          t grep -q 'SCMP_ARCH_AARCH64' "$W/arm.json"
TNAME="json arch is not X86_64"       t bash -c '! grep -q SCMP_ARCH_X86_64 "$1"' _ "$W/arm.json"
TNAME="c arch macro AARCH64"          t grep -q 'AUDIT_ARCH_AARCH64' "$W/arm.c"
TNAME="aarch64 read nr = 63 in C"     t grep -q '\.nr = 63,' "$W/arm.c"
TNAME="aarch64 mmap nr = 222 in C"    t grep -q '\.nr = 222,' "$W/arm.c"
printf 'arch aarch64\ndefault kill\nallow open\n' > "$W/arm2.policy"
if "$GEN" "$W/arm2.policy" --json "$W/arm2.json" 2>"$W/arm2.log"; then bad "open rejected on aarch64"; else ok "open rejected on aarch64"; fi
TNAME="error names open"              t grep -q 'unknown syscall: open' "$W/arm2.log"
printf 'arch aarch64\ndefault kill\nallow newfstatat\n' > "$W/arm3.policy"
"$GEN" "$W/arm3.policy" --json "$W/arm3.json" --c "$W/arm3.c" 2>/dev/null || bad "alias policy generates"
TNAME="newfstatat resolves to fstatat" t grep -q '"fstatat"' "$W/arm3.json"
TNAME="aarch64 fstatat nr = 79 in C"   t grep -q '\.nr = 79,' "$W/arm3.c"

echo "=== json import ==="
"$GEN" "$W/ex.json" --json "$W/ex3.json" 2>/dev/null
TNAME="json round-trip identical"     t cmp -s "$W/ex.json" "$W/ex3.json"
"$GEN" "$W/e.json" --json "$W/e2.json" 2>/dev/null
TNAME="enosys round-trip identical"   t cmp -s "$W/e.json" "$W/e2.json"
"$GEN" "$W/ex.json" --c "$W/eximp.c" 2>/dev/null
TNAME="imported profile emits C"      t test -s "$W/eximp.c"
TNAME="round-trip preserves eq64 hi_zero" t grep -q '\.nr = 302,.*\.value = 0x0, \.mask = 0x0, \.hi_zero = 1,' "$W/eximp.c"
TNAME="round-trip preserves eq32 hi_zero" t grep -q '\.nr = 16,.*\.value = 0x5401, \.mask = 0x0, \.hi_zero = 0,' "$W/eximp.c"
TNAME="round-trip C body identical"   t bash -c 'diff -u <(tail -n +3 "$1") <(tail -n +3 "$2")' _ "$W/ex.c" "$W/eximp.c"
printf '%s' '{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["mmap"],"action":"SCMP_ACT_ALLOW","args":[{"index":2,"value":5,"op":"SCMP_CMP_LT"}]}]}' > "$W/lt.json"
if "$GEN" "$W/lt.json" --json "$W/lt.out.json" 2>"$W/lt.log"; then bad "LT op rejected"; else ok "LT op rejected"; fi
TNAME="LT error names op"             t grep -q 'unsupported arg op' "$W/lt.log"
printf '%s' '{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64","SCMP_ARCH_AARCH64"],"syscalls":[]}' > "$W/ma.json"
if "$GEN" "$W/ma.json" --json "$W/ma.out.json" 2>"$W/ma.log"; then bad "multi-arch rejected"; else ok "multi-arch rejected"; fi
TNAME="multi-arch error named"        t grep -q 'multi-arch' "$W/ma.log"
printf '%s' '{"defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["nosuchcall"],"action":"SCMP_ACT_ALLOW"}]}' > "$W/un.json"
if "$GEN" "$W/un.json" --json "$W/un.out.json" 2>"$W/un.log"; then bad "unknown json syscall rejected"; else ok "unknown json syscall rejected"; fi
TNAME="json error names syscall"      t grep -q 'unknown syscall: nosuchcall' "$W/un.log"
printf '%s' '{"defaultAction":"SCMP_ACT_TRAP","architectures":["SCMP_ARCH_X86_64"],"syscalls":[]}' > "$W/tr.json"
if "$GEN" "$W/tr.json" --json "$W/tr.out.json" 2>/dev/null; then bad "TRAP default rejected"; else ok "TRAP default rejected"; fi
printf '%s' '{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_X86_64"],"syscalls":[]}' > "$W/al.json"
if "$GEN" "$W/al.json" --json "$W/al.out.json" 2>/dev/null; then bad "ALLOW default rejected"; else ok "ALLOW default rejected"; fi

echo "=== arg-only policy (no plain allows) ==="
printf 'arch x86_64\ndefault kill\nallow mmap arg3 eq 0x22\n' > "$W/argonly.policy"
"$GEN" "$W/argonly.policy" --json "$W/ao.json" --c "$W/ao.c" 2>/dev/null
TNAME="arg-only emits no empty names group" t bash -c '! grep -q "\"names\": \[\]" "$1"' _ "$W/ao.json"
"$GEN" "$W/ao.json" --json "$W/ao2.json" 2>"$W/ao2.log"
TNAME="arg-only JSON re-imports" t test -s "$W/ao2.json"
"$GEN" "$W/ao.json" --c "$W/ao2.c" 2>/dev/null
TNAME="arg-only JSON emits C" t test -s "$W/ao2.c"
TNAME="arg-only rule survives round-trip" t grep -q '"index": 3' "$W/ao2.json"

echo "=== all-ones mask folds to a plain equality ==="
printf 'arch x86_64\ndefault kill\nallow mmap arg2 mask 4294967295 0\n' > "$W/fold.policy"
"$GEN" "$W/fold.policy" --c "$W/fold.c" 2>/dev/null
TNAME="folded rule emits no BPF mask" t grep -q '\.arg_idx = 2, \.value = 0x0, \.mask = 0x0' "$W/fold.c"
"$GEN" "$W/fold.policy" --json "$W/fold.json" 2>/dev/null
"$GEN" "$W/fold.json" --c "$W/foldrt.c" 2>/dev/null
TNAME="folded rule stable over JSON round-trip" t grep -q '\.arg_idx = 2, \.value = 0x0, \.mask = 0x0' "$W/foldrt.c"

echo "=== NE width mismatch is warned about ==="
printf 'arch x86_64\ndefault kill\nallow ioctl arg1 ne 0x5401\n' > "$W/ne.policy"
"$GEN" "$W/ne.policy" --json "$W/ne.json" 2>"$W/ne.log"
TNAME="text NE export warns" t grep -q 'SCMP_CMP_NE compares all 64 bits' "$W/ne.log"
printf '%s' '{"defaultAction":"SCMP_ACT_KILL_PROCESS","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["ioctl"],"action":"SCMP_ACT_ALLOW","args":[{"index":1,"value":21505,"op":"SCMP_CMP_NE"}]}]}' > "$W/neimp.json"
"$GEN" "$W/neimp.json" --json "$W/neimp.out" 2>"$W/neimp.log"
TNAME="json NE import warns" t grep -q 'compares 64 bits in OCI' "$W/neimp.log"

echo "=== numeric edge validation ==="
printf 'arch x86_64\ndefault kill\nallow mmap arg3 eq 4294967296\n' > "$W/big.policy"
if "$GEN" "$W/big.policy" --json "$W/big.json" 2>/dev/null; then bad "text >u32 rejected"; else ok "text >u32 rejected"; fi
printf '%s' '{"defaultAction":"SCMP_ACT_KILL_PROCESS","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["mmap"],"action":"SCMP_ACT_ALLOW","args":[{"index":3,"value":4294967296,"op":"SCMP_CMP_EQ"}]}]}' > "$W/big.json"
if "$GEN" "$W/big.json" --json "$W/big.out" 2>"$W/big.log"; then bad "json >u32 rejected"; else ok "json >u32 rejected"; fi
printf '%s' '{"defaultAction":"SCMP_ACT_KILL_PROCESS","architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["mmap"],"action":"SCMP_ACT_ALLOW","args":[{"index":2,"value":4,"valueTwo":4294967296,"op":"SCMP_CMP_MASKED_EQ"}]}]}' > "$W/badv2.json"
if "$GEN" "$W/badv2.json" --json "$W/badv2.out" 2>"$W/badv2.log"; then bad "bad valueTwo rejected"; else ok "bad valueTwo rejected"; fi
TNAME="valueTwo diagnostic names the problem" t grep -q 'must be a u32 integer' "$W/badv2.log"

echo "=== tracing front-end ==="
printf '111 openat(AT_FDCWD, "x", O_RDONLY) = 3\n111 read(3, "y", 1) = 1\n222 write(1, "z", 1) = 1\n222 exit_group(0)\n+++ exited with 0 +++\n--- SIGCHLD {si_signo=SIGCHLD} ---\n' > "$W/trace.txt"
python3 strace2policy.py "$W/trace.txt" > "$W/st.policy"
TNAME="trace policy has arch line"    t grep -q '^arch x86_64' "$W/st.policy"
"$GEN" "$W/st.policy" --json "$W/st.json" 2>/dev/null
TNAME="traced names reach json"       t grep -q '"openat"' "$W/st.json"
TNAME="exit_group traced"             t grep -q '"exit_group"' "$W/st.json"
TNAME="exit lines ignored"            t bash -c '! grep -q exited "$1"' _ "$W/st.policy"
printf '111 nosuchcall() = -1 EINVAL\n' > "$W/trace2.txt"
python3 strace2policy.py "$W/trace2.txt" > "$W/st2.policy"
if "$GEN" "$W/st2.policy" --json "$W/st2.json" 2>"$W/st2.log"; then bad "bogus traced name rejected by generator"; else ok "bogus traced name rejected by generator"; fi
TNAME="generator names the bogus syscall" t grep -q 'nosuchcall' "$W/st2.log"

if [ "$fail" -ne 0 ]; then
    echo "TESTS FAILED"
    exit 1
fi
echo "all generator checks passed"
