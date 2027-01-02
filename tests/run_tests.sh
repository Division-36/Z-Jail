#!/bin/bash
SELF="$(cd "$(dirname "$0")"&&pwd)"
Z="${SELF}/../z_jail"
D="${SELF}/build" P=0 F=0 S=0
msg() { printf "  %-40s %s\n" "$1" "$2"; }
pass() { P=$((P+1)); msg "$1" "PASS"; }
fail() { F=$((F+1)); msg "$1" "FAIL"; echo "$2"; }
skip() { S=$((S+1)); msg "$1" "SKIP"; }
pe() { timeout -k 2 20 "$Z" --root="$1" --seccomp-enforce -- "$2" </dev/null 2>/dev/null; return $?; }
pe_dyn() { timeout -k 2 20 "$Z" --root="$1" --dynamic -- "$2" </dev/null 2>/dev/null; return $?; }
test_ok_dyn() {
  pe_dyn "$2" "$3"; local e=$?
  skip_if "$e" "$1" && return
  if [[ $e -eq 0 ]]; then pass "$1"; else fail "$1" "ec=$e"; fi
}
skip_if() { local e=$1; [ "$e" = "125" ] && { S=$((S+1)); msg "$2" "SKIP (ec=125)"; return 0; }; return 1; }
# Audit files are append-only by design (chattr +a), so plain rm fails on
# filesystems that honor the flag (ext4/xfs/btrfs). Clear the flag first.
rm_audit() { chattr -a "$@" 2>/dev/null; rm -f "$@" 2>/dev/null; }
echo "=== Z-Jail Test Suite ==="
make -C "$SELF" setup >/dev/null || { echo "test setup FAILED"; exit 1; }
mkdir -p "$D/audits"
# The suite owns the repo-root build/audits/ directory: audit files are
# append-only by design (chattr +a), so reset it (flag first) each run.
chattr -R -a "$SELF/../build/audits" 2>/dev/null
rm -rf "$SELF/../build/audits" 2>/dev/null
mkdir -p "$SELF/../build/audits"
test_b2b() {
  local o; o="$("$D/blake2b_known" 2>&1)"; local e=$?
  if [[ $e -ne 0 ]] || echo "$o" | grep -q "MISMATCH"; then fail "$1" "ec=$e: $o"; else pass "$1"; fi
}
test_ok() {
  pe "$2" "$3"; local e=$?
  skip_if "$e" "$1" && return
  if [[ $e -eq 0 ]]; then pass "$1"; else fail "$1" "ec=$e"; fi
}
# A seccomp-killed child surfaces as exit 1 from z_jail (parent maps signal
# death to 1). Anything else (103 setup, 124 timeout, payload error codes)
# is NOT a kill and must fail the scenario.
test_killed() {
  pe "$2" "$3"; local e=$?
  skip_if "$e" "$1" && return
  if [[ $e -eq 1 ]]; then pass "$1"; else fail "$1" "ec=$e (want 1 = killed)"; fi
}
test_killed_dyn() {
  pe_dyn "$2" "$3"; local e=$?
  skip_if "$e" "$1" && return
  if [[ $e -eq 1 ]]; then pass "$1"; else fail "$1" "ec=$e (want 1 = killed)"; fi
}
run_z() { timeout -k 2 20 "$Z" "$@" </dev/null 2>/dev/null; return $?; }
test_ec() {
  local name=$1 exp=$2; shift 2
  run_z "$@"; local e=$?
  skip_if "$e" "$name" && return
  if [[ $e = "$exp" ]]; then pass "$name"; else fail "$name" "ec=$e (want $exp)"; fi
}
test_unit() {
  "$D/$2" >/dev/null 2>&1; local e=$?
  if [[ $e -eq 0 ]]; then pass "$1"; else fail "$1" "ec=$e"; fi
}
test_b2b  "scenario 0: blake2b_regress"
test_sec() {
  "$D/seccomp_filter_test" 2>&1; local e=$?
  if [[ $e -eq 0 ]]; then pass "$1"; else fail "$1" "ec=$e"; fi
}
test_sec "scenario 1: seccomp_filter"
test_ok   "scenario 2: hello_static"     "$D/roots/hello"   bin/hello_static
test_killed "scenario 3: hello_dynamic (W^X rejects dynamic exec)" "$D/roots/hello_dynamic" bin/hello_dynamic
test_ok   "scenario 4: execve_replacement" "$D/roots/execve" bin/payload_execve_replacement
test_ok   "scenario 5: fd_inherited_read" "$D/roots/fd_inh" bin/payload_fd_inherited_read
test_killed "scenario 6: mmap_bad_flags" "$D/roots/mmap_bad" bin/payload_mmap_bad_flags
test_ok   "scenario 7: mmap_good_allowed" "$D/roots/mmap_good" bin/payload_mmap_good
test_killed "scenario 8: mmap_prot_exec" "$D/roots/mmap_protexec" bin/payload_mmap_prot_exec
test_killed "scenario 9: mmap_self_modify" "$D/roots/mmap_self" bin/payload_mmap_self_modify
test_killed "scenario 10: ptrace"  "$D/roots/ptrace"  bin/payload_ptrace
test_killed "scenario 11: socket" "$D/roots/socket"  bin/payload_socket
test_killed "scenario 12: chroot_escape" "$D/roots/chroot" bin/payload_chroot_escape
test_killed "scenario 13: double_chroot" "$D/roots/dbl_chroot" bin/payload_double_chroot
test_killed "scenario 14: mount_replay" "$D/roots/mount" bin/payload_mount_replay
test_ec "scenario 15: fork bomb bounded by RLIMIT_NPROC (no seccomp)" 0 --root="$D/roots/cpu_exh" -- bin/payload_cpu_exhaust
test_killed "scenario 16: signal_parent" "$D/roots/signal" bin/payload_signal_parent
hash=$(b2sum -l 256 "$SELF/../z_jail" | cut -c1-64)
test_ec "scenario 17: self_hash correct (space form)" 0 --root="$D/roots/self_hash_match" --seccomp-enforce --self-hash "$hash" -- bin/hello_static
test_ok_dyn "scenario 18: hello_dynamic (--dynamic)" "$D/roots/hello_dynamic" bin/hello_dynamic
# 19: stdio isatty path with stdout=/dev/null (character device)
timeout -k 2 20 "$Z" --root="$D/roots/hello_dynamic" --dynamic -- bin/hello_dynamic </dev/null >/dev/null 2>/dev/null; e=$?
if skip_if "$e" "scenario 19: dynamic stdio stdout=/dev/null"; then :; elif [[ $e -eq 0 ]]; then pass "scenario 19: dynamic stdio stdout=/dev/null"; else fail "scenario 19: dynamic stdio stdout=/dev/null" "ec=$e"; fi
test_killed_dyn "scenario 20: mmap anon PROT_EXEC under --dynamic" "$D/roots/mmap_protexec" bin/payload_mmap_prot_exec
test_killed_dyn "scenario 21: mprotect-to-exec under --dynamic" "$D/roots/mprotect_exec" bin/payload_mprotect_exec
test_ok_dyn "scenario 22: mmap file PROT_EXEC under --dynamic" "$D/roots/mmap_file_exec" bin/payload_mmap_file_exec
test_killed_dyn "scenario 23: mmap file RWX under --dynamic" "$D/roots/mmap_file_rwx" bin/payload_mmap_file_rwx
test_killed_dyn "scenario 24: mmap file SHARED exec under --dynamic" "$D/roots/mmap_file_shared" bin/payload_mmap_file_shared
( exec 1500</dev/null; pe "$D/roots/fdhigh" bin/payload_fds ); e=$?
if skip_if "$e" "scenario 25: fd scrub covers high fds"; then :; elif [[ $e -eq 0 ]]; then pass "scenario 25: fd scrub covers high fds"; else fail "scenario 25: fd scrub covers high fds" "ec=$e"; fi
test_ok "scenario 26: host files invisible + rootfs unwritable" "$D/roots/isolation" bin/payload_isolation
ZJAIL_MARKER=zjail-ok timeout -k 2 20 "$Z" --root="$D/roots/envargs" --seccomp-enforce -- bin/payload_env_args hello world </dev/null 2>/dev/null; e=$?
if skip_if "$e" "scenario 27: env + argv passthrough"; then :; elif [[ $e -eq 0 ]]; then pass "scenario 27: env + argv passthrough"; else fail "scenario 27: env + argv passthrough" "ec=$e"; fi
test_ec "scenario 28: exit code 42 propagation" 42 --root="$D/roots/exit42" --seccomp-enforce -- bin/payload_exit42
test_killed "scenario 29: segfault rejected" "$D/roots/segfault" bin/payload_segfault
test_ok "scenario 30: RLIMIT_AS bounds allocation" "$D/roots/allocfail" bin/payload_alloc_fail
test_ok "scenario 31: RLIMIT_NOFILE bounds open" "$D/roots/openmany" bin/payload_open_many
test_ec "scenario 32: no packet/mount/caps without seccomp" 0 --root="$D/roots/privilege" -- bin/payload_privilege
test_ok_dyn "scenario 33: dynamic exec chain" "$D/roots/dynchain" bin/payload_dynamic_exec
test_ok_dyn "scenario 34: guest uid/gid + cwd under --dynamic" "$D/roots/getids" bin/payload_getids
rm_audit "$SELF/../build/audits/hello_static.audit.json"; mkdir -p "$SELF/../build/audits"
(cd "$SELF/.." && pe "$D/roots/hello" bin/hello_static >/dev/null 2>&1); e1=$?
(cd "$SELF/.." && pe "$D/roots/hello" bin/hello_static >/dev/null 2>&1); e2=$?
if [[ $e1 -eq 125 || $e2 -eq 125 ]]; then skip "scenario 35: audit hash-chain verifies"
elif AUDIT_FILE="$SELF/../build/audits/hello_static.audit.json" TARGET_FILE="$D/roots/hello/bin/hello_static" python3 - <<'PY'
import json, hashlib, os
prev = '0'*64; n = 0
want_fp = hashlib.blake2b(open(os.environ['TARGET_FILE'],'rb').read(), digest_size=32).hexdigest()
for line in open(os.environ['AUDIT_FILE']):
    line = line.rstrip('\n'); n += 1
    rec = json.loads(line)
    assert rec['prev_hash'] == prev, 'chain broken'
    assert rec['content_fingerprint'] == want_fp, 'fingerprint mismatch'
    assert rec['exit_code'] == 0 and rec['verdict'] == 'DETERMINISTIC', 'verdict mismatch'
    prev = hashlib.blake2b(line.encode(), digest_size=32).hexdigest()
assert n >= 2, 'need at least 2 records'
PY
then pass "scenario 35: audit hash-chain verifies"; else fail "scenario 35: audit hash-chain verifies" "python check failed"; fi
v=$("$Z" --version 2>/dev/null); want="Z-Jail/$(cat "$SELF/../VERSION")"
if [[ $v = "$want" ]] && grep -q "^version = \"$(cat "$SELF/../VERSION")\"" "$SELF/../pyproject.toml"; then pass "scenario 36: --version matches VERSION file"; else fail "scenario 36: --version matches VERSION file" "got '$v' want '$want' (or pyproject out of sync)"; fi
if "$Z" --help 2>/dev/null | grep -q -- '--dynamic'; then pass "scenario 37: --help lists --dynamic"; else fail "scenario 37: --help lists --dynamic" "flag missing"; fi
test_ec "scenario 38: unknown flag rejected" 1 --bogus
test_ec "scenario 39: missing target rejected" 1 --root="$D/roots/hello"
test_ec "scenario 40: missing binary in root (103)" 103 --root="$D/roots/hello" --seccomp-enforce -- bin/does_not_exist
test_ec "scenario 41: missing rootfs (104)" 104 --root="$D/roots/no_such_dir" --seccomp-enforce -- bin/hello_static
test_ec "scenario 42: self-hash mismatch (3)" 3 --root="$D/roots/self_hash_mismatch" --seccomp-enforce --self-hash=0000000000000000000000000000000000000000000000000000000000000000 -- bin/hello_static
test_ec "scenario 43: dynamic missing libs (103)" 103 --root="$D/roots/dyn_nolibs" --dynamic -- bin/hello_dynamic
test_ok_dyn "scenario 44: hello_static under --dynamic" "$D/roots/hello" bin/hello_static
test_ok_dyn "scenario 45: fd inherited read (dynamic)" "$D/roots/fd_inh" bin/payload_fd_inherited_read_dyn
test_killed_dyn "scenario 46: memfd_create exec trick under --dynamic" "$D/roots/memfdexec" bin/payload_memfd_exec
test_killed_dyn "scenario 47: RX->RW->RX mprotect chain under --dynamic" "$D/roots/mprotect_chain" bin/payload_mprotect_chain
test_ec "scenario 48: self-hash bad hex (2)" 2 --root="$D/roots/self_hash_match" --seccomp-enforce --self-hash zz -- bin/hello_static
test_ec "scenario 49: root is a regular file (104)" 104 --root="$SELF/../VERSION" --seccomp-enforce -- bin/hello_static
test_ec "scenario 50: non-executable target (103)" 103 --root="$D/roots/nonexec" --seccomp-enforce -- bin/payload_exit42
test_ec "scenario 51: exit code 255 propagation" 255 --root="$D/roots/exit255" --seccomp-enforce -- bin/payload_exit255
test_ec "scenario 52: dynamic missing libc only (127)" 127 --root="$D/roots/dyn_nolibc" --dynamic -- bin/hello_dynamic
mkdir -p "$SELF/../build/audits"
printf 'VICTIM' > "$SELF/../build/audits/victim.txt"
rm_audit "$SELF/../build/audits/hello_static.audit.json"
ln -sfn victim.txt "$SELF/../build/audits/hello_static.audit.json"
(cd "$SELF/.." && pe "$D/roots/hello" bin/hello_static >/dev/null 2>&1); e=$?
victim=$(cat "$SELF/../build/audits/victim.txt" 2>/dev/null)
rm_audit "$SELF/../build/audits/hello_static.audit.json" "$SELF/../build/audits/victim.txt"
if skip_if "$e" "scenario 53: audit symlink refused, victim intact"; then :; elif [[ $e -eq 1 && $victim = "VICTIM" ]]; then pass "scenario 53: audit symlink refused, victim intact"; else fail "scenario 53: audit symlink refused, victim intact" "ec=$e victim='$victim'"; fi
zj_tmp=$(mktemp -d)
(cd "$zj_tmp" && timeout -k 2 20 "$Z" --root="$D/roots/hello" --seccomp-enforce -- bin/hello_static </dev/null >/dev/null 2>/dev/null); e=$?
if skip_if "$e" "scenario 54: fingerprint cwd independence"; then :; elif [[ $e -ne 0 ]]; then fail "scenario 54: fingerprint cwd independence" "ec=$e"
elif AUDIT_FILE="$zj_tmp/build/audits/hello_static.audit.json" TARGET_FILE="$D/roots/hello/bin/hello_static" python3 -c "
import json,hashlib,os
rec=json.loads(open(os.environ['AUDIT_FILE']).readlines()[-1])
want=hashlib.blake2b(open(os.environ['TARGET_FILE'],'rb').read(),digest_size=32).hexdigest()
assert rec['content_fingerprint']==want, (rec['content_fingerprint'],want)
"; then pass "scenario 54: fingerprint cwd independence"; else fail "scenario 54: fingerprint cwd independence" "fingerprint mismatch"; fi
chattr -R -a "$zj_tmp/build/audits" 2>/dev/null; rm -rf "$zj_tmp"
cp "$D/roots/exit42/bin/payload_exit42" "$D/roots/exit42/bin/weird\"name"
rm_audit "$SELF/../build/audits/weird\"name.audit.json"
(cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/exit42" --seccomp-enforce -- 'bin/weird"name' </dev/null >/dev/null 2>/dev/null); e=$?
if skip_if "$e" "scenario 55: audit JSON escapes special chars"; then :; elif [[ $e -ne 42 ]]; then fail "scenario 55: audit JSON escapes special chars" "ec=$e"
elif AUDIT_FILE="$SELF/../build/audits/weird\"name.audit.json" python3 -c "
import json,os
rec=json.loads(open(os.environ['AUDIT_FILE']).readlines()[-1])
assert rec['exit_code']==42, rec
"; then pass "scenario 55: audit JSON escapes special chars"; else fail "scenario 55: audit JSON escapes special chars" "audit JSON invalid"; fi
out=$(printf 'zjail-token' | timeout -k 2 20 "$Z" --root="$D/roots/fd_inh" --seccomp-enforce -- bin/payload_fd_inherited_read 2>/dev/null); e=$?
if skip_if "$e" "scenario 56: stdin token echoed byte-exact"; then :; elif [[ $e -eq 0 && $out = "zjail-token" ]]; then pass "scenario 56: stdin token echoed byte-exact"; else fail "scenario 56: stdin token echoed byte-exact" "ec=$e out='$out'"; fi
test_ec "scenario 57: --root space form" 0 --root "$D/roots/hello" --seccomp-enforce -- bin/hello_static
test_ec "scenario 58: --root= empty rejected" 1 --root= --seccomp-enforce -- bin/hello_static
test_ec "scenario 59: missing --root rejected" 1 --seccomp-enforce -- bin/hello_static
test_ok_dyn "scenario 60: readdir under --dynamic" "$D/roots/dynreaddir" bin/payload_readdir
test_ok_dyn "scenario 61: C++ static local (futex) under --dynamic" "$D/roots/dyncpp" bin/payload_cpp
test_ok_dyn "scenario 62: dlopen libm under --dynamic" "$D/roots/dyndlopen" bin/payload_dlopen
test_killed_dyn "scenario 63: pthread_create beyond dynamic scope" "$D/roots/dynthread" bin/payload_pthread
test_unit "scenario 64: util unit tests" util_unit_test
test_unit "scenario 65: audit unit tests" audit_unit_test
test_unit "scenario 66: seccomp emitter structure" seccomp_emitter_test
test_ec "scenario 67: --timeout-sec=1 stops spinner (1)" 1 --root="$D/roots/spin" --seccomp-enforce --timeout-sec=1 -- bin/payload_spin
test_ec "scenario 68: --as-mb=64 bounds allocation" 0 --root="$D/roots/allocfail" --seccomp-enforce --as-mb=64 -- bin/payload_alloc_fail
test_ec "scenario 69: --timeout-sec=0 rejected" 1 --root="$D/roots/hello" --timeout-sec=0 -- bin/hello_static
test_ec "scenario 70: --as-mb out of range rejected" 1 --root="$D/roots/hello" --as-mb=99999 -- bin/hello_static
test_ok_dyn "scenario 71: closefrom under --dynamic" "$D/roots/dynclosefrom" bin/payload_closefrom
test_ok_dyn "scenario 72: openat2 under --dynamic" "$D/roots/dynopenat2" bin/payload_openat2
rm_audit "$SELF/../build/audits/payload_exit42.audit.json"
( ulimit -f 0; (cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/exit42" --seccomp-enforce -- bin/payload_exit42 >/dev/null 2>/dev/null) ); e=$?
rm_audit "$SELF/../build/audits/payload_exit42.audit.json"
if skip_if "$e" "scenario 73: audit write failure exits 1"; then :; elif [[ $e -eq 1 ]]; then pass "scenario 73: audit write failure exits 1"; else fail "scenario 73: audit write failure exits 1" "ec=$e (want 1)"; fi
rm -rf /tmp/zj_linktest; mkdir -p /tmp/zj_linktest/victimdir /tmp/zj_linktest/work
printf 'SECRET' > /tmp/zj_linktest/victimdir/keep.txt
ln -s /tmp/zj_linktest/victimdir /tmp/zj_linktest/work/build
(cd /tmp/zj_linktest/work && timeout -k 2 20 "$Z" --root="$D/roots/hello" --seccomp-enforce -- bin/hello_static </dev/null >/dev/null 2>&1); e=$?
if skip_if "$e" "scenario 74: audit intermediate symlink refused"; then :; elif [[ $e -eq 1 && ! -e /tmp/zj_linktest/victimdir/audits ]]; then pass "scenario 74: audit intermediate symlink refused"; else fail "scenario 74: audit intermediate symlink refused" "ec=$e"; fi
rm -rf /tmp/zj_linktest
rm_audit "$SELF/../build/audits/tool.audit.json"
(cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/abslink" --seccomp-enforce -- bin/tool >/dev/null 2>&1); e=$?
if skip_if "$e" "scenario 75: fingerprint follows jail symlink"; then :; elif [[ $e -ne 42 ]]; then fail "scenario 75: fingerprint follows jail symlink" "ec=$e (want 42)"
elif AUDIT_FILE="$SELF/../build/audits/tool.audit.json" TARGET_FILE="$D/roots/abslink/usr/bin/tool" python3 -c "
import json,hashlib,os
rec=json.loads(open(os.environ['AUDIT_FILE']).readlines()[-1])
want=hashlib.blake2b(open(os.environ['TARGET_FILE'],'rb').read(),digest_size=32).hexdigest()
assert rec['content_fingerprint']==want, (rec['content_fingerprint'],want)
"; then pass "scenario 75: fingerprint follows jail symlink"; else fail "scenario 75: fingerprint follows jail symlink" "fingerprint mismatch"; fi
test_ok "scenario 76: guest inherits bare SIGXFSZ disposition" "$D/roots/sigxfsz" bin/payload_sigxfsz
rm_audit "$SELF/../build/audits/payload_spin.audit.json"
(cd "$SELF/.." && exec "$Z" --root="$D/roots/spin" --seccomp-enforce --timeout-sec=30 -- bin/payload_spin </dev/null >/dev/null 2>&1) & zp=$!
sleep 0.5; kill -TERM $zp; wait $zp; e=$?
if skip_if "$e" "scenario 77: SIGTERM forwarded, escalation after grace"; then :; elif [[ $e -ne 1 ]]; then fail "scenario 77: SIGTERM forwarded, escalation after grace" "ec=$e (want 1)"
elif AUDIT_FILE="$SELF/../build/audits/payload_spin.audit.json" python3 -c "
import json,os
rec=json.loads(open(os.environ['AUDIT_FILE']).readlines()[-1])
assert rec['verdict']=='REJECT' and rec['exit_code']==-9, rec
"; then pass "scenario 77: SIGTERM forwarded, escalation after grace"; else fail "scenario 77: SIGTERM forwarded, escalation after grace" "audit mismatch"; fi
rm_audit "$SELF/../build/audits/payload_sigterm42.audit.json"
(cd "$SELF/.." && exec "$Z" --root="$D/roots/sigterm42" --seccomp-enforce -- bin/payload_sigterm42 </dev/null >/dev/null 2>&1) & zp=$!
sleep 0.5; kill -TERM $zp; wait $zp; e=$?
if skip_if "$e" "scenario 78: handler guest exits 42, verdict REJECT"; then :; elif [[ $e -ne 42 ]]; then fail "scenario 78: handler guest exits 42, verdict REJECT" "ec=$e (want 42)"
elif AUDIT_FILE="$SELF/../build/audits/payload_sigterm42.audit.json" python3 -c "
import json,os
rec=json.loads(open(os.environ['AUDIT_FILE']).readlines()[-1])
assert rec['verdict']=='REJECT' and rec['exit_code']==42, rec
"; then pass "scenario 78: handler guest exits 42, verdict REJECT"; else fail "scenario 78: handler guest exits 42, verdict REJECT" "audit mismatch"; fi
python3 -c 'import signal,os,sys; signal.signal(signal.SIGCHLD,signal.SIG_IGN); os.execv(sys.argv[1],sys.argv[1:])' "$Z" --root="$D/roots/exit42" --seccomp-enforce -- bin/payload_exit42 >/dev/null 2>&1; e=$?
if skip_if "$e" "scenario 79: SIGCHLD-IGN launcher still reaps guest"; then :; elif [[ $e -eq 42 ]]; then pass "scenario 79: SIGCHLD-IGN launcher still reaps guest"; else fail "scenario 79: SIGCHLD-IGN launcher still reaps guest" "ec=$e (want 42)"; fi
"$Z" --root="$D/roots/blockfifo" --seccomp-enforce -- bin/payload_blockfifo </dev/null >/dev/null 2>&1 & zp=$!
sleep 0.5; gp=$(pgrep -P $zp | head -1)
kill -9 $zp 2>/dev/null; wait $zp 2>/dev/null
gone=0
if [ -n "$gp" ]; then for i in $(seq 1 20); do kill -0 $gp 2>/dev/null || { gone=1; break; }; sleep 0.1; done; fi
if [ -n "$gp" ] && [ $gone -eq 0 ]; then kill -9 $gp 2>/dev/null; fi
if [ -z "$gp" ]; then fail "scenario 80: parent SIGKILL reaps guest via PDEATHSIG" "no guest pid found"
elif [ $gone -eq 1 ]; then pass "scenario 80: parent SIGKILL reaps guest via PDEATHSIG"
else fail "scenario 80: parent SIGKILL reaps guest via PDEATHSIG" "guest $gp still alive"; fi
badname=$(printf 'bad\001name')
cp "$D/roots/exit42/bin/payload_exit42" "$D/roots/exit42/bin/$badname"
rm_audit "$SELF/../build/audits/$badname.audit.json"
(cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/exit42" --seccomp-enforce -- "bin/$badname" >/dev/null 2>&1); e=$?
if skip_if "$e" "scenario 81: control-char path round-trips in audit"; then :; elif [[ $e -ne 42 ]]; then fail "scenario 81: control-char path round-trips in audit" "ec=$e (want 42)"
elif BADNAME="$badname" python3 -c "
import json,glob,os
cands=glob.glob('build/audits/bad*.json')
assert cands, 'no audit file'
rec=json.loads(open(cands[0]).readlines()[-1])
assert rec['executable']=='bin/'+os.environ['BADNAME'], repr(rec['executable'])
"; then pass "scenario 81: control-char path round-trips in audit"; else fail "scenario 81: control-char path round-trips in audit" "audit mismatch"; fi
rm -f "$D/roots/exit42/bin/$badname"; rm_audit "$SELF/../build/audits/$badname.audit.json"
badname=$(printf 'bad\377name')
cp "$D/roots/exit42/bin/payload_exit42" "$D/roots/exit42/bin/$badname"
rm_audit "$SELF/../build/audits/$badname.audit.json"
# No timeout wrapper here: some coreutils implementations (uutils, now
# shipped by GitHub runners) reject non-UTF-8 argv with exit 125 before
# running anything, which would masquerade as "namespaces unavailable".
# The target refuses pre-launch (or exits immediately if it ever ran),
# so it cannot hang.
"$Z" --root="$D/roots/exit42" --seccomp-enforce -- "bin/$badname" </dev/null >/dev/null 2>&1; e=$?
if skip_if "$e" "scenario 82: invalid UTF-8 path refused pre-launch"; then :; elif [[ $e -eq 1 && ! -e "$SELF/../build/audits/$badname.audit.json" ]]; then pass "scenario 82: invalid UTF-8 path refused pre-launch"; else fail "scenario 82: invalid UTF-8 path refused pre-launch" "ec=$e"; fi
rm -f "$D/roots/exit42/bin/$badname"
cp "$D/roots/exit42/bin/payload_exit42" "$D/roots/exit42/bin/café"
rm_audit "$SELF/../build/audits/café.audit.json"
(cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/exit42" --seccomp-enforce -- "bin/café" >/dev/null 2>&1); e=$?
if skip_if "$e" "scenario 83: valid UTF-8 path round-trips"; then :; elif [[ $e -ne 42 ]]; then fail "scenario 83: valid UTF-8 path round-trips" "ec=$e (want 42)"
elif AUDIT_FILE="$SELF/../build/audits/café.audit.json" python3 -c "
import json,os
rec=json.loads(open(os.environ['AUDIT_FILE']).readlines()[-1])
assert rec['executable']=='bin/café', repr(rec['executable'])
"; then pass "scenario 83: valid UTF-8 path round-trips"; else fail "scenario 83: valid UTF-8 path round-trips" "audit mismatch"; fi
rm -f "$D/roots/exit42/bin/café"; rm_audit "$SELF/../build/audits/café.audit.json"
out=$(timeout -k 2 20 "$Z" --root="$D/roots/hello_dynamic" --seccomp-enforce -- bin/hello_dynamic </dev/null 2>&1 >/dev/null); e=$?
if skip_if "$e" "scenario 84: static profile refuses dynamic target with hint"; then :; elif [[ $e -eq 1 && $out == *"--dynamic"* ]]; then pass "scenario 84: static profile refuses dynamic target with hint"; else fail "scenario 84: static profile refuses dynamic target with hint" "ec=$e out='$out'"; fi
test_ec "scenario 85: --profile=auto selects dynamic" 0 --profile=auto --root="$D/roots/hello_dynamic" -- bin/hello_dynamic
test_ec "scenario 86: --profile=auto selects static" 0 --profile=auto --root="$D/roots/hello" -- bin/hello_static
test_ec "scenario 87: --profile=bogus rejected" 1 --profile=bogus --root="$D/roots/hello" -- bin/hello_static
# 88: without seccomp, the PDEATHSIG guard kills a guest that tries to
# disarm its parent-death protection (signal death -> z_jail exits 1),
# and the audit record proves it was SIGSYS (-31), not any other death.
rm_audit "$SELF/../build/audits/payload_pdeath_disarm.audit.json"
run_z --root="$D/roots/pdeathdisarm" -- bin/payload_pdeath_disarm; e=$?
if skip_if "$e" "scenario 88: no-seccomp guest cannot disarm PDEATHSIG"; then :
elif [[ $e -ne 1 ]]; then fail "scenario 88: no-seccomp guest cannot disarm PDEATHSIG" "ec=$e (want 1)"
elif AUDIT_FILE="$SELF/../build/audits/payload_pdeath_disarm.audit.json" python3 -c "
import json,os
rec=json.loads(open(os.environ['AUDIT_FILE']).readlines()[-1])
assert rec['exit_code']==-31 and rec['verdict']=='REJECT', rec
"; then pass "scenario 88: no-seccomp guest cannot disarm PDEATHSIG (SIGSYS)"
else fail "scenario 88: no-seccomp guest cannot disarm PDEATHSIG" "audit does not show SIGSYS"; fi
# 89: external anchor receives the committed tip (digest of the last
# record line) after a synced write.
rm_audit "$SELF/../build/audits/hello_static.audit.json"
zj_anchor_dir=$(mktemp -d "$D/anchor.XXXXXX")
printf '#!/bin/sh\nprintf "%%s" "$1" > "%s/tip"\n' "$zj_anchor_dir" > "$zj_anchor_dir/anchor.sh"
chmod 0700 "$zj_anchor_dir/anchor.sh"
(cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/hello" --seccomp-enforce --audit-anchor="$zj_anchor_dir/anchor.sh" -- bin/hello_static >/dev/null 2>&1); e=$?
if skip_if "$e" "scenario 89: audit anchor receives committed tip"; then :; elif [[ $e -ne 0 ]]; then fail "scenario 89: audit anchor receives committed tip" "ec=$e (want 0)"
elif ANCHOR_TIP="$zj_anchor_dir/tip" AUDIT_FILE="$SELF/../build/audits/hello_static.audit.json" python3 -c "
import hashlib,os
lines=[l.rstrip(chr(10)) for l in open(os.environ['AUDIT_FILE']) if l.strip()]
want=hashlib.blake2b(lines[-1].encode(),digest_size=32).hexdigest()
got=open(os.environ['ANCHOR_TIP']).read()
assert got==want,(got,want)
"; then pass "scenario 89: audit anchor receives committed tip"; else fail "scenario 89: audit anchor receives committed tip" "tip mismatch"; fi
rm -rf "$zj_anchor_dir"
# 90: a failing anchor is an operator-visible failure (exit 1) after a
# durable local write.
zj_anchor_dir=$(mktemp -d "$D/anchor.XXXXXX")
printf '#!/bin/sh\nexit 3\n' > "$zj_anchor_dir/anchor.sh"
chmod 0700 "$zj_anchor_dir/anchor.sh"
(cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/hello" --seccomp-enforce --audit-anchor="$zj_anchor_dir/anchor.sh" -- bin/hello_static >/dev/null 2>&1); e=$?
rm -rf "$zj_anchor_dir"
if skip_if "$e" "scenario 90: failing audit anchor exits 1"; then :; elif [[ $e -eq 1 ]]; then pass "scenario 90: failing audit anchor exits 1"; else fail "scenario 90: failing audit anchor exits 1" "ec=$e (want 1)"; fi
# 91/92: anchor misconfiguration is rejected before launch (no guest run).
# 91 asserts the diagnostic and that no audit record was written, so it
# fails if the absolute-path check is removed (the guest would run and the
# anchor would fail later, still exiting 1).
rm_audit "$SELF/../build/audits/hello_static.audit.json"
err=$(cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/hello" --seccomp-enforce --audit-anchor=anchor.sh -- bin/hello_static </dev/null 2>&1 >/dev/null); e=$?
if skip_if "$e" "scenario 91: relative --audit-anchor rejected"; then :
elif [[ $e -eq 1 && $err == *audit-anchor* && ! -e "$SELF/../build/audits/hello_static.audit.json" ]]; then pass "scenario 91: relative --audit-anchor rejected"
else fail "scenario 91: relative --audit-anchor rejected" "ec=$e err='$err' audit_record=$([ -e "$SELF/../build/audits/hello_static.audit.json" ] && echo yes || echo no)"; fi
test_ec "scenario 92: --audit-anchor with --no-audit rejected" 1 --root="$D/roots/hello" --seccomp-enforce --audit-anchor=/bin/true --no-audit -- bin/hello_static
# 93: parent SIGKILL reaps the guest without seccomp too (PDEATHSIG
# guard mode; guard must not interfere with SIGKILL delivery).
"$Z" --root="$D/roots/blockfifo" -- bin/payload_blockfifo </dev/null >/dev/null 2>&1 & zp=$!
sleep 0.5; gp=$(pgrep -P $zp | head -1)
kill -9 $zp 2>/dev/null; wait $zp 2>/dev/null
gone=0
if [ -n "$gp" ]; then for i in $(seq 1 20); do kill -0 $gp 2>/dev/null || { gone=1; break; }; sleep 0.1; done; fi
if [ -n "$gp" ] && [ $gone -eq 0 ]; then kill -9 $gp 2>/dev/null; fi
if [ -z "$gp" ]; then fail "scenario 93: parent SIGKILL reaps guest without seccomp" "no guest pid found"
elif [ $gone -eq 1 ]; then pass "scenario 93: parent SIGKILL reaps guest without seccomp"
else fail "scenario 93: parent SIGKILL reaps guest without seccomp" "guest $gp still alive"; fi
# 94: the x32 ABI shares the x86_64 audit arch and sets bit 30 in the
# syscall number; the guard must strip it (44 = kernel without x32).
run_z --root="$D/roots/pdeathx32" -- bin/payload_pdeath_x32; e=$?
if skip_if "$e" "scenario 94: x32 prctl cannot disarm PDEATHSIG"; then :
elif [[ $e -eq 1 || $e -eq 44 ]]; then pass "scenario 94: x32 prctl cannot disarm PDEATHSIG"
else fail "scenario 94: x32 prctl cannot disarm PDEATHSIG" "ec=$e (want 1 killed, 44 no x32 ABI)"; fi
test_unit "scenario 95: sandbox unit tests (parent-death decision)" sandbox_unit_test
test_ec "scenario 96: --audit-anchor with --quiet rejected" 1 --root="$D/roots/hello" --seccomp-enforce --audit-anchor=/bin/true --quiet -- bin/hello_static
zj_anchor_dir=$(mktemp -d "$D/anchor.XXXXXX")
printf '#!/bin/sh\nexit 0\n' > "$zj_anchor_dir/real.sh"; chmod 0700 "$zj_anchor_dir/real.sh"
ln -s real.sh "$zj_anchor_dir/link.sh"
test_ec "scenario 97: symlink --audit-anchor rejected" 1 --root="$D/roots/hello" --seccomp-enforce --audit-anchor="$zj_anchor_dir/link.sh" -- bin/hello_static
rm -rf "$zj_anchor_dir"
# 98: a regular, owner-only but non-executable anchor is refused before launch
# (open_anchor requires at least one execute bit), not only at exec time.
zj_anchor_dir=$(mktemp -d "$D/anchor.XXXXXX")
printf '#!/bin/sh\nexit 0\n' > "$zj_anchor_dir/noexec.sh"
chmod 0644 "$zj_anchor_dir/noexec.sh"
err=$(cd "$SELF/.." && timeout -k 2 20 "$Z" --root="$D/roots/hello" --seccomp-enforce --audit-anchor="$zj_anchor_dir/noexec.sh" -- bin/hello_static </dev/null 2>&1 >/dev/null); e=$?
if skip_if "$e" "scenario 98: non-executable anchor rejected"; then :
elif [[ $e -eq 1 && $err == *audit-anchor* && $err == *executable* ]]; then pass "scenario 98: non-executable anchor rejected"
else fail "scenario 98: non-executable anchor rejected" "ec=$e err='$err'"; fi
rm -rf "$zj_anchor_dir"
echo;echo "=== $P passed, $F failed, $S skipped ==="
if [[ $F -gt 0 ]]; then exit $F; elif [[ $S -gt 0 ]]; then echo "refusing to pass with $S skipped scenarios (run as root)"; exit 2; else exit 0; fi
