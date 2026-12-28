# seccomp-BPF whitelist

30 entries allowed; everything else is killed (`SECCOMP_RET_KILL`):

```
read, write, openat, close, lseek, brk, mmap(arg-restricted), munmap,
execve, exit_group, rt_sigaction, rt_sigprocmask, rt_sigreturn, getrandom,
uname, clock_gettime, fstat, arch_prctl, mprotect(arg-restricted), prlimit64(arg-restricted),
readlinkat, rseq, set_robust_list, set_tid_address, access, pread64,
readlink, newfstatat, ioctl(TCGETS/TCGETS2 only, two entries)
```

`uname`, `readlink`, `newfstatat` and the terminal `ioctl` queries are
needed because glibc's static startup uses them on kernel 5.15 (verified
by the 22.04 VM matrix run; the same calls are already allowed in the
dynamic profile).

`rt_sigreturn` is needed for a guest signal handler to return. Without a
whitelist (no `--seccomp-enforce`), a minimal guard filter is still
installed: it allows everything except `prctl(PR_SET_PDEATHSIG)`, so the
guest cannot disarm its parent-death protection (the x32 syscall bit is
masked before the comparison).

The last nine (`arch_prctl` .. `pread64`) are the C-runtime startup calls that
a modern statically-linked glibc program needs before `main`; without them
even a trivial static binary is killed at load time.

Argument-level restrictions:

```
mmap     : flags == 0x22 (MAP_PRIVATE | MAP_ANONYMOUS)  AND  (prot & PROT_EXEC) == 0
mprotect : (prot & PROT_EXEC) == 0        # preserves W^X; no page becomes executable
prlimit64: new_limit == NULL (full 64-bit check: low word and high word
           both compared; a nonzero pointer with a zero low word is killed)
ioctl    : request == TCGETS (0x5401) or TCGETS2 (0x802C542A)  # terminal queries only
```

The `mprotect` and `prlimit64` restrictions are essential: an unrestricted
`mprotect` would let a guest turn a writable page executable (defeating the
`mmap` PROT_EXEC ban), and an unrestricted `prlimit64` would let it lift the
CPU/AS/NPROC limits set by the sandbox.

Because the policy forbids executable file mappings, **only statically-linked
targets run under the default profile**: a dynamically-linked program is
rejected because its loader (`ld.so`) must `mmap` shared-library code
with `PROT_EXEC`.

## Dynamic profile (`--dynamic`, filter `dynamic-v1`)

Selected with `--dynamic` (implies `--seccomp-enforce`; filter `dynamic-v1`:
43 entries, 12 arg rules, 166 instructions, max jump 163). Same syscall surface,
plus informational calls (`getpid`, `getuid`/`geteuid`/`getgid`/`getegid`,
`getcwd`, `faccessat`, `writev`, `futex`, `getdents64`, `close_range`,
`openat2`) and `ioctl` restricted to `TCGETS`/`TCGETS2` (stdio `isatty()`
checks). `mmap` becomes two alternatives
(first match wins, arg failure falls through to the next alternative):

Profile selection is the operator's choice: `--dynamic` selects this
profile directly, `--profile=auto` selects it when the target carries a
`PT_INTERP` segment, and static enforcement of a dynamic target is
refused before launch with a hint to use `--dynamic`.

```
mmap alt A: (flags & 0x22) == 0x22 (MAP_PRIVATE|MAP_ANONYMOUS), MAP_SHARED clear, AND (prot & PROT_EXEC) == 0
mmap alt B: (flags & MAP_PRIVATE) set, MAP_SHARED clear, MAP_ANONYMOUS clear,
            fd != -1, NOT (prot & PROT_WRITE|PROT_EXEC both set)
mprotect : unchanged -- (prot & PROT_EXEC) == 0
```

Executable memory comes only from a direct file-backed private mapping
(an ELF segment). Anonymous exec and `mprotect`-to-exec stay banned in
both profiles. Threads are out of scope (`RLIMIT_NPROC=1`;
`pthread_create` is killed). Stage with
`scripts/stage-dynamic.sh <binary> <root>` and keep the root read-only
for the guest — file exec trusts file provenance.

The filter checks the architecture (`AUDIT_ARCH_X86_64`) first and rejects
mismatches. For each whitelisted syscall number a comparison is emitted
that either allows the call or falls through to the terminating action.

## Generating profiles (`seccomp-profile-generator`)

`tools/seccomp-profile-generator` compiles a declarative text policy
(groups, allow/deny, per-argument rules, ENOSYS-fallback preset) into
OCI JSON and/or a C table for the emitter above. Deny-by-default, deny
wins, unknown names are errors. The decision logic is specified in
`tests/formal/ProfileGenerator.tla` and the format is documented in
`tools/README.md` (see ADR 005). The generated C table is exercised end
to end by `tests/gen_profile_test.c` through the real emitter. OCI JSON
profiles import back into the same model (round-trip checked), and
`tools/strace2policy.py` turns traced runs into policy skeletons for
hand review (error paths and argument rules stay manual).

See `docs/BENCHMARKS.md` for measured performance and
`docs/AUDIT_SCHEMA.md` for the audit record format.
