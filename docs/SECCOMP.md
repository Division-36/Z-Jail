# seccomp-BPF whitelist

24 syscalls allowed; everything else is killed (`SECCOMP_RET_KILL`):

```
read, write, openat, close, lseek, brk, mmap(arg-restricted), munmap,
execve, exit_group, rt_sigaction, rt_sigprocmask, getrandom,
clock_gettime, fstat, arch_prctl, mprotect(arg-restricted), prlimit64(arg-restricted),
readlinkat, rseq, set_robust_list, set_tid_address, access, pread64
```

The last nine (`arch_prctl` .. `pread64`) are the C-runtime startup calls that
a modern statically-linked glibc program needs before `main`; without them
even a trivial static binary is killed at load time.

Argument-level restrictions:

```
mmap     : flags == 0x22 (MAP_PRIVATE | MAP_ANONYMOUS)  AND  (prot & PROT_EXEC) == 0
mprotect : (prot & PROT_EXEC) == 0        # preserves W^X; no page becomes executable
prlimit64: new_limit == NULL (full 64-bit check: low word and high word
           both compared; a nonzero pointer with a zero low word is killed)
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

Selected with `--dynamic` (implies `--seccomp-enforce`). Same syscall surface,
plus informational calls (`getpid`, `getuid`/`geteuid`/`getgid`/`getegid`,
`uname`, `getcwd`, `newfstatat`, `faccessat`, `writev`, `futex`,
`getdents64`) and `ioctl` restricted to
`TCGETS`/`TCGETS2` (stdio `isatty()` checks). `mmap` becomes two alternatives
(first match wins, arg failure falls through to the next alternative):

```
mmap alt A: (flags & 0x22) == 0x22 (MAP_PRIVATE|MAP_ANONYMOUS), MAP_SHARED clear, AND (prot & PROT_EXEC) == 0
mmap alt B: (flags & MAP_PRIVATE) set, MAP_SHARED clear, MAP_ANONYMOUS clear,
            fd != -1, NOT (prot & PROT_WRITE|PROT_EXEC both set)
mprotect : unchanged -- (prot & PROT_EXEC) == 0
```

Executable memory can therefore only come from a direct file-backed private
mapping (an ELF segment). Anonymous executable mappings and
`mprotect`-to-executable remain banned, preserving W^X. Scope is
single-threaded dynamically linked programs (`RLIMIT_NPROC=1` still applies;
`pthread_create` is killed by the filter). Keep the dynamic rootfs
read-only for the guest: file-backed exec trusts file provenance, so a
guest-writable directory would let the guest execute files it wrote itself.
Stage targets with `scripts/stage-dynamic.sh <binary> <root>`.

The filter checks the architecture (`AUDIT_ARCH_X86_64`) first and rejects
mismatches. For each whitelisted syscall number a comparison is emitted
that either allows the call or falls through to the terminating action.

See `docs/BENCHMARKS.md` for measured performance and
`docs/AUDIT_SCHEMA.md` for the audit record format.
