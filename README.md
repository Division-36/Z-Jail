<div align="center">
  <img src="assets/zjail.jpg" alt="Z-Jail" width="120"/>
  <h1>Z-Jail</h1>
  <p>
    Multi-layer sandbox for native code execution on Linux.<br/>
    Seven ordered isolation layers — zero external dependencies, ~111 KiB static-PIE binary (musl dist, stripped).
  </p>
  <img src="https://img.shields.io/badge/platform-Linux%205.4%2B-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/language-C99-lightgrey?style=flat-square"/>
  <img src="https://img.shields.io/badge/license-MIT-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/size-~111%20KiB-green?style=flat-square"/>
</div>

---

```text
┌──────────────────────────────────────────────────────┐
│                    Z-Jail                            │
├──────────────────────────────────────────────────────┤
│  rlimits           (CPU, AS, NOFILE, NPROC caps)     │
│  Namespaces       (mount, pid, net, ipc, uts)        │
│  pivot_root       (chroot on steroids)               │
│  NO_NEW_PRIVS     (no privilege escalation)          │
│  Capabilities     (drop all, lock securebits)        │
│  seccomp-BPF      (whitelist-v1: 30 entries)         │
│  Audit            (JSON logging + BLAKE2b hashing)   │
└──────────────────────────────────────────────────────┘
```

---

## Table of Contents

- [Quick Start](#quick-start)
- [Why Z-Jail](#why-z-jail)
- [Architecture](#architecture)
- [Layers](#layers)
- [Usage](#usage)
- [Build & Install](#build--install)
- [Testing](#testing)
- [Formal Verification](#formal-verification)
- [Performance](#performance)
- [Threat Model](#threat-model)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [License](#license)

---

## Quick Start

```sh
git clone https://github.com/Division-36/Z-Jail.git
cd Z-Jail
make
sudo ./z_jail --root=/path/to/rootfs --seccomp-enforce -- /bin/ls
```

The `--root` directory should contain a minimal filesystem with the target binary and its dependencies (for static binaries, just the binary is enough).

---

## Why Z-Jail

Existing sandboxing solutions make trade-offs:

|                    | **Z-Jail**  | **Firecracker** | **gVisor** | **bwrap** | **nsjail** |
|--------------------|-------------|-----------------|------------|-----------|------------|
| External deps      | **zero**    | libc, seccomp   | Go runtime | libc      | libc, protobuf |
| Binary size        | **~111 KiB** (musl dist) | 20+ MiB         | 40+ MiB    | ~70 KiB   | ~1 MiB     |
| VM isolation       | no          | yes (microVM)   | no (sandbox)| no        | no        |
| seccomp whitelist  | **yes**     | no              | yes        | optional  | yes        |
| Content hashing    | **yes**     | no              | no         | no        | no         |
| Audit JSON         | **yes**     | no              | yes        | no        | partial    |
| Build complexity   | **one `make`** | complex     | complex    | trivial   | moderate   |

Z-Jail fills the niche between `bwrap` (minimal, no seccomp-by-default) and `nsjail` (featureful, heavy deps). It is designed for **CI pipelines, CTF jail challenges, and lightweight code evaluation** where you need defence-in-depth without pulling in a container runtime.

---

## Architecture

### Data Flow

```mermaid
flowchart LR
    CLI[CLI args] --> P[parse_args]
    P --> C{clone namespaces}
    C -->|child| CR[child_run]
    C -->|parent| W[waitpid]
    CR --> RL[setrlimit]
    RL --> FD[close fds >= 3]
    FD --> DUMP[PR_SET_DUMPABLE=0]
    DUMP --> PV[pivot_root]
    PV --> NNP[PR_SET_NO_NEW_PRIVS]
    NNP --> CAP[drop capabilities]
    CAP --> SC[seccomp-BPF]
    SC --> SIG[signal parent]
    SIG --> EX[execve target]
    W --> A[audit JSON]
    A --> EXIT[exit]
```

### Layer Ordering

Each layer is ordered so that a later layer can't be undone by an earlier one:

1. **setrlimit** — cap CPU, address space, file count, processes before anything else
2. **fd scrub** — close all inherited fds except the report pipe
3. **PR_SET_DUMPABLE=0** — core dumps disabled, /proc/self/mem locked down
4. **pivot_root** — detach from host filesystem; old root unmounted lazily
5. **PR_SET_NO_NEW_PRIVS** — no setuid, no `capset` escalation after this point
6. **drop_caps** — zero out all capabilities, lock securebits
7. **seccomp-BPF** — restrict syscalls to whitelist only
8. **signal parent** — tell the parent the sandbox is ready
9. **execve** — replace process with the target binary

```mermaid
sequenceDiagram
    participant P as Parent
    participant C as Child
    P->>C: clone (NEWNS|NEWPID|NEWNET|NEWIPC|NEWUTS)
    Note over C: setrlimit(CPU, AS, NOFILE, NPROC)
    Note over C: close(all fds > 2)
    Note over C: PR_SET_DUMPABLE=0
    Note over C: pivot_root → chdir("/") → umount -l
    Note over C: PR_SET_NO_NEW_PRIVS
    Note over C: capset(all zero) + securebits
    Note over C: seccomp(SECCOMP_MODE_FILTER, whitelist)
    C->>P: write(pipe, ready=1)
    Note over C: execve(target)
    P->>P: waitpid
    P->>P: write audit JSON
```

---

## Layers

Z-Jail applies seven ordered isolation mechanisms in the child before `execve`,
each chosen so that a later step cannot be undone by re-executing an earlier one.
The parent creates the child with `clone()` requesting five namespaces
(mount, PID, network, IPC, UTS), then the child runs the following pipeline:

### 1. Resource limits
`setrlimit` caps CPU time, address space, open files, and process count
before any guest-influenced code runs, bounding fork bombs and memory exhaustion.

### 2. File-descriptor scrub
All inherited descriptors except the parent report pipe are closed,
preventing leaked handles from crossing `execve`.

### 3. Dumpability off
`PR_SET_DUMPABLE=0` disables core dumps and restricts `/proc/self/mem` access.

### 4. `pivot_root`
The mount namespace root is replaced with the supplied root directory:
the directory is bind-mounted onto itself, `pivot_root` swaps the mount tree,
the process `chdir`s to the new root, and the old root is lazily detached
and removed. This is strictly stronger than `chroot(2)` because the previous
root is unmounted rather than merely hidden.

### 5. `NO_NEW_PRIVS`
`PR_SET_NO_NEW_PRIVS` prevents any subsequent privilege gain through setuid
binaries, file capabilities, or LSM transitions. Irreversible.

### 6. Capability drop
User and group IDs are changed while `CAP_SETUID` is still held, after which
`capset` zeroes all capability sets and the securebits are locked, so
capabilities cannot be re-enabled.

### 7. seccomp-BPF (whitelist-v1)
A whitelist filter is installed; non-whitelisted calls are terminated.
Allow-list of 30 entries:

| Syscall | Number | Notes |
|---------|--------|-------|
| `read` | 0 | stdin |
| `write` | 1 | stdout/stderr + report pipe |
| `openat` | 257 | file access (not `open`) |
| `close` | 3 | — |
| `lseek` | 8 | — |
| `brk` | 12 | heap management |
| `mmap` | 9 | arg-restricted: `flags == 0x22` exactly (MAP_PRIVATE\|MAP_ANONYMOUS) and `prot & PROT_EXEC == 0` |
| `munmap` | 11 | — |
| `execve` | 59 | single exec at startup |
| `exit_group` | 231 | clean process exit |
| `rt_sigaction` | 13 | signal handlers |
| `rt_sigprocmask` | 14 | signal masking |
| `rt_sigreturn` | 15 | handler return |
| `getrandom` | 318 | random number source |
| `uname` | 63 | kernel identification (glibc startup on kernel 5.15) |
| `readlink` | 89 | glibc startup on kernel 5.15 |
| `newfstatat` | 262 | glibc stat path on kernel 5.15 |
| `ioctl` | 16 | arg-restricted: `TCGETS`/`TCGETS2` only (stdio terminal queries) |
| `clock_gettime` | 228 | timing |
| `fstat` | 5 | file metadata |
| `arch_prctl` | 158 | TLS setup |
| `mprotect` | 10 | arg-restricted: `prot & PROT_EXEC == 0` (preserves W^X) |
| `prlimit64` | 302 | arg-restricted: `new_limit == NULL` full 64-bit (low + high word both zero; read-only) |
| `readlinkat` | 267 | — |
| `rseq` | 334 | glibc restartable sequences |
| `set_robust_list` | 273 | glibc thread init |
| `set_tid_address` | 218 | glibc init |
| `access` | 21 | — |
| `pread64` | 17 | — |

The nine (`arch_prctl` .. `pread64`) are the C-runtime startup calls a
modern statically-linked glibc program needs before `main`. The BPF filter is
generated dynamically: for each whitelist entry a jump chain is emitted that
either allows (if syscall matches) or falls through to KILL. Architecture is
checked first (`AUDIT_ARCH_X86_64`).

Six argument-level rules preserve the policy's intent:
- `mmap` constrained to `flags == MAP_PRIVATE|MAP_ANONYMOUS (0x22)` and `PROT_EXEC` clear (two rules)
- `mprotect` restricted so `PROT_EXEC` is never set (enforces W^X)
- `prlimit64` restricted to `NULL` new-limit argument, checked full 64-bit (guest can read but not raise limits)
- `ioctl` restricted to the `TCGETS`/`TCGETS2` terminal queries (two rules)

The filter is verified independently by a standalone test
(`tests/seccomp_filter_test.c`) that fork+execves test cases against
a real `prctl(PR_SET_SECCOMP)` without needing root.

**Dynamic targets (`--dynamic`).** For dynamically linked programs, pass
`--dynamic` to enable seccomp with the `dynamic-v1` profile. The loader's
file-backed `MAP_PRIVATE` segment mappings may be executable; everything
else that could manufacture executable memory stays banned (anonymous
exec, `MAP_SHARED`, RWX, `mprotect` adding `PROT_EXEC`), so W^X holds.
Stage the target with `scripts/stage-dynamic.sh <binary> <root>` and keep
the root read-only for the guest. Single-threaded programs only
(`RLIMIT_NPROC=1`). Profile selection stays the operator's:
`--profile=auto` opts into PT_INTERP-based selection, and static
enforcement of a dynamic target is refused before launch with a hint.

### Audit record
After the child exits, the parent emits a JSON audit record conforming to a
versioned schema (`z-jail.audit/v1`). The record includes execution duration,
exit code, a verdict field, the active seccomp filter name and whitelist size,
the enabled namespaces, and a `content_fingerprint`: a BLAKE2b-256 digest of
the target binary computed by the parent. An optional `--self-hash` flag lets
an operator pin the expected digest so tampering with the executable is
detected before results are trusted.

Written to `build/audits/<binary-name>.audit.json`. The `content_fingerprint` is
the canonical BLAKE2b-256 hash of the target binary (reproducible with
`b2sum -l 256` of the staged in-jail file), computed by the parent before launch. Records form a
hash chain via `prev_hash`, and the file is opened without following symlinks in
any path component and marked append-only (`chattr +a`) so it cannot be
truncated or overwritten in place. See [docs/AUDIT_SCHEMA.md](docs/AUDIT_SCHEMA.md).

---

## Usage

```text
z_jail --root=<dir> [--seccomp-enforce] [--dynamic] [--profile=auto] [--timeout-sec=<s>] [--as-mb=<mb>] [--self-hash=<hex>]
       [--audit-anchor=<cmd>] [--quiet] [--no-audit] [--verbose] -- <program> [args...]
```

| Flag | Description |
|------|-------------|
| `--root=<dir>` | Sandbox root directory (required) |
| `--seccomp-enforce` | Enable seccomp-BPF syscall whitelist |
| `--dynamic` | Enable the `dynamic-v1` profile (implies seccomp): runs dynamically linked targets; stage interpreter/libs with `scripts/stage-dynamic.sh` |
| `--profile=auto` | Enforce the profile matching the target (dynamic if it has PT_INTERP, otherwise static) |
| `--timeout-sec=<s>` | CPU time limit in seconds (1–3600, default 30) |
| `--as-mb=<mb>` | Address-space limit in MiB (16–8192, default 256) |
| `--self-hash=<hex>` | Verify binary matches expected BLAKE2b-256 hash |
| `--audit-anchor=<cmd>` | After each synced audit record, run `<cmd> <tip-hash> <audit-path>` (external trust anchor; absolute path to a root-owned, non-writable executable) |
| `--quiet` | Suppress audit output |
| `--no-audit` | Disable audit file creation entirely |
| `--verbose` | Enable debug logging |
| `--version` | Show build ID (`Z-Jail/1.2.0`) |
| `--help` | Show usage and exit |

### Examples

```sh
# Run a static binary with all protections
sudo z_jail --root=./roots --seccomp-enforce -- bin/hello_static

# Run a dynamically linked binary (stage ld.so + libraries into the root first)
scripts/stage-dynamic.sh ./bin/hello_dynamic ./roots/dyn
sudo z_jail --root=./roots/dyn --dynamic -- bin/hello_dynamic

# Run with binary integrity verification
sudo z_jail --root=./roots --seccomp-enforce \
  --self-hash=$(b2sum -l 256 z_jail | cut -c1-64) -- bin/program

# Quiet mode (no audit JSON)
sudo z_jail --root=./roots --quiet -- bin/program

# Disable audit file creation entirely
sudo z_jail --root=./roots --no-audit -- bin/program
```

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Child exited normally (verdict: DETERMINISTIC) |
| 1 | Child was killed by signal (verdict: REJECT) |
| 2 | Self-hash: bad hex string or file unreadable |
| 3 | Self-hash: mismatch (binary has been tampered with) |
| 101 | Child setup error (rlimit, etc.) |
| 102 | Child seccomp filter installation failed |
| 103 | Child execve failed (binary not found, no exec permission) |
| 104 | Child pivot_root failed |
| 105 | Child capability drop failed |
| 125 | Namespace creation failed (run as root? kernel support?) |

Exit 1 also covers an enabled audit record that could not be written.
When the parent receives SIGINT/SIGTERM/SIGHUP it forwards the signal to
the guest, waits a 2 s grace (a second signal escalates immediately),
then SIGKILLs it; the audit verdict is REJECT and the exit code above is
still the guest's. If the parent dies, the guest's `PR_SET_PDEATHSIG`
removes it; the protection is re-armed after the credential drop and
rechecked through a pidfd plus a pipe whose HUP is published before the
kernel consumes the parent-death signal, and a guest cannot clear it in
any mode (the seccomp profiles contain no `prctl`; without seccomp a
minimal guard filter kills `PR_SET_PDEATHSIG` attempts, masking the x32
syscall bit). See `man z_jail` (SIGNALS).

---

## Build & Install

### Requirements

- Linux kernel ≥ 5.4 (namespaces, seccomp-BPF, pivot_root)
- GCC ≥ 11 (tested on 11, 13.3, 15.2)
- No external libraries — just the standard C toolchain
- For the test suite (root required): python3 and procps (`pgrep`)

### Commands

```sh
make              # build z_jail (static-PIE; dist tarball ships it stripped)
make install      # install to /usr/local/bin + man page
make clean        # remove build artifacts
make dist         # create release tarball
make check        # smoke test (asserts --version matches VERSION)
```

### Prebuilt packages

The release tarball ships the prebuilt binary, man page and completions, so
no toolchain is needed:

```sh
tar xzf z-jail-1.2.0.tar.gz
sudo install -m 755 z_jail /usr/local/bin/
sudo install -m 644 man/z_jail.1 /usr/local/share/man/man1/
```

| Channel | Install |
|---|---|
| RubyGems (Linux x86_64) | `gem install zjail` |
| Homebrew tap (Linux) | `brew tap division-36/tap && brew install zjail` |
| Nix | `nix run github:Division-36/Z-Jail` |
| Container (Linux x86_64) | `docker run --rm ghcr.io/division-36/z-jail:1.2.0 --version` |
| Debian/Ubuntu (apt) | signed repository, see below |
| PyPI | wheel built by `make packages`; not published yet |

The apt repository is signed with the maintainer's GPG key
`EE312DB36D291264CFA633D88425CD491504A21A` (expires 2028-12-22; verify the
fingerprint out of band before trusting the key):

```sh
curl -fsSL https://division-36.github.io/Z-Jail/apt/z-jail-archive-keyring.asc \
  | sudo tee /usr/share/keyrings/z-jail-archive-keyring.asc >/dev/null
echo "deb [signed-by=/usr/share/keyrings/z-jail-archive-keyring.asc] https://division-36.github.io/Z-Jail/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/z-jail.list
sudo apt update && sudo apt install zjail
```

The sandbox itself needs `mount` and `pivot_root` privileges, so run it on the
host (or a VM with the right capabilities), not inside an unprivileged
container.

The binary is built as a Position Independent Executable with `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, full RELRO, and `-z now`.

### Compile-time Options

```sh
make CC=clang CFLAGS="-O3 -march=native"   # custom compiler/flags
```

### Packaging (in-tree sources)

Packaging sources live in the tree: a Python package (`pyproject.toml`,
`zjail/`, platform wheel carrying the Linux x86_64 binary), a Ruby gem
(`zjail.gemspec`, `lib/zjail.rb`), distro templates under `packaging/`
(Arch PKGBUILD, Fedora spec, Homebrew formula), and a Nix flake
(`flake.nix`). `make packages` builds the wheel and the gem with the musl
binary staged in (`_dist/packages/`); the Ruby gem is published on
RubyGems (`gem install zjail`, Linux x86_64), and the Python wheel is
built and verified but not published yet.

---

## Testing

### Quick Test (no root)

```sh
# seccomp filter logic (23 checks: 11 static profile + 12 dynamic profile)
tests/build/seccomp_filter_test

# BLAKE2b known-answer test
tests/build/blake2b_known
```

These don't need root and run in under 100 ms.

### Full Test Suite

```sh
make -C tests setup          # build payloads + test roots
sudo bash tests/run_tests.sh # 98 scenarios (indexed 0-97)
```

Requires root for namespace creation. The test suite covers:

| # | Scenario | Type | What it tests |
|---|----------|------|---------------|
| 0 | blake2b_regress | known-answer | BLAKE2b implementation correctness |
| 1 | seccomp_filter | standalone BPF | 23 sub-checks: 11 static profile + 12 dynamic profile |
| 2 | hello_static | ok | Basic static binary execution |
| 3 | hello_dynamic | killed | Dynamic binary rejected under the default static whitelist (W^X blocks PROT_EXEC for ld.so) |
| 4 | execve_replacement | ok | one policy-conformant execve at startup |
| 5 | fd_inherited_read | ok | stdin/stdout inherited correctly |
| 6 | mmap_bad_flags | killed | mmap with MAP_SHARED blocked |
| 7 | mmap_good_allowed | ok | mmap with MAP_PRIVATE\|ANONYMOUS allowed |
| 8 | mmap_prot_exec | killed | mmap with PROT_EXEC blocked |
| 9 | mmap_self_modify | killed | Self-modifying code blocked |
| 10 | ptrace | killed | ptrace blocked |
| 11 | socket | killed | socket creation blocked |
| 12 | chroot_escape | killed | chroot syscall blocked |
| 13 | double_chroot | killed | Double chroot blocked |
| 14 | mount_replay | killed | Mount syscall blocked |
| 15 | cpu_exhaust | ok | fork bomb bounded by RLIMIT_NPROC (not CPU) |
| 16 | signal_parent | killed | Signal to parent blocked |
| 17 | self_hash | ok | Binary integrity verification |
| 18 | hello_dynamic (--dynamic) | ok | Dynamically linked binary runs under the dynamic-v1 profile (loader file mappings allowed, anonymous exec still banned) |
| 19 | dynamic stdio /dev/null | ok | printf `isatty` ioctl path with character-device stdout |
| 20 | mmap anon exec (--dynamic) | killed | Anonymous PROT_EXEC still banned in dynamic profile |
| 21 | mprotect-to-exec (--dynamic) | killed | mprotect cannot add PROT_EXEC |
| 22 | mmap file exec (--dynamic) | ok | File-backed private executable mapping allowed |
| 23 | mmap file RWX (--dynamic) | killed | PROT_WRITE+PROT_EXEC together banned |
| 24 | mmap file SHARED exec (--dynamic) | killed | MAP_SHARED banned |
| 25 | fd scrub high fds | ok | Inherited fd 1500 closed before exec |
| 26 | isolation | ok | Host files invisible, rootfs unwritable, no pivot residue |
| 27 | env + argv | ok | Environment and arguments pass through exactly |
| 28 | exit 42 | exit 42 | Exit-code propagation |
| 29 | segfault | killed (signal) | Crash surfaces as REJECT with parent exit 1 |
| 30 | RLIMIT_AS | ok (bounded) | 512 MiB mmap fails under the 256 MiB cap |
| 31 | RLIMIT_NOFILE | ok (bounded) | Opens stop at the 16-fd cap |
| 32 | privilege (no seccomp) | ok | Packet sockets/mount denied; caps, bounding set, groups empty; NNP set |
| 33 | dynamic exec chain | ok | execve to a dynamic target under the same filter |
| 34 | guest ids + cwd (--dynamic) | ok | nobody:nogroup identity, cwd = `/` |
| 35 | audit hash-chain | ok | External prev_hash + fingerprint verification |
| 36 | --version | ok | Matches the `VERSION` file exactly |
| 37 | --help | ok | Lists `--dynamic` |
| 38 | unknown flag | exit 1 | Fail-closed CLI parsing |
| 39 | missing target | exit 1 | Fail-closed CLI parsing |
| 40 | missing binary | exit 103 | execve failure mapping |
| 41 | missing rootfs | exit 104 | pivot failure mapping |
| 42 | self-hash mismatch | exit 3 | Integrity check enforced |
| 43 | dynamic missing libs | exit 103 | Missing interpreter handled |
| 44 | hello_static (--dynamic) | ok | Static target also fine under dynamic profile |
| 45 | fd inherited (dynamic) | ok | stdin/stdout survive under dynamic profile |
| 46 | memfd exec trick (--dynamic) | killed | memfd_create not in any profile |
| 47 | mprotect RX-RW-RX chain (--dynamic) | killed | No path back to executable writable memory |
| 48 | self-hash bad hex | exit 2 | Malformed hash rejected |
| 49 | root is a file | exit 104 | Bad rootfs rejected |
| 50 | non-executable target | exit 103 | Permission failure mapping |
| 51 | exit 255 | exit 255 | Exit-code propagation at the boundary |
| 52 | dynamic missing libc | exit 127 | Loader error path (writev) under dynamic profile |
| 53 | audit symlink | refused | Pre-planted symlink rejected fail-closed; victim intact |
| 54 | fingerprint cwd | ok | Fingerprint correct from an unrelated working directory |
| 55 | audit JSON escape | ok | Quote in filename still yields valid JSON |
| 56 | stdin token echo | ok | Byte-exact stdin-to-stdout transfer |
| 57 | --root space form | ok | `--root <dir>` accepted |
| 58 | --root= empty | exit 1 | Empty value rejected |
| 59 | missing --root | exit 1 | Root directory is required |
| 60 | readdir (--dynamic) | ok | Directory listing via getdents64 |
| 61 | C++ static local (--dynamic) | ok | iostream + function-local static (futex guard) |
| 62 | dlopen libm (--dynamic) | ok | Runtime-loadable libraries with staged deps |
| 63 | pthread_create (--dynamic) | killed | Threads are outside the dynamic profile scope (clone banned) |
| 64 | util unit tests | unit | hex/BLAKE2b/epoch primitives (10 checks) |
| 65 | audit unit tests | unit | Chain load/append, partial tail, symlink refusal, concurrent writers (29 checks) |
| 66 | seccomp emitter structure | unit | Generated BPF shape for both profiles (len, offsets ≤255, ALLOW counts) |
| 67 | --timeout-sec=1 | killed (CPU) | Spinner stopped by RLIMIT_CPU at the configured limit |
| 68 | --as-mb=64 | ok (bounded) | Allocation bound follows the flag, not just the default |
| 69 | --timeout-sec=0 | exit 1 | Out-of-range limit rejected |
| 70 | --as-mb=99999 | exit 1 | Out-of-range limit rejected |
| 71 | closefrom (--dynamic) | ok | close_range-based fd closing works |
| 72 | openat2 (--dynamic) | ok | Modern openat2 path works |
| 73 | audit write failure | exit 1 | Enabled audit that cannot be written surfaces as failure |
| 74 | audit intermediate symlink | refused | Symlinked audit parent component refused, nothing created through it |
| 75 | fingerprint jail symlink | ok | Fingerprint equals `b2sum` of the jail-resolved target |
| 76 | SIGXFSZ disposition | ok | Guest inherits the bare disposition (ignore stays in the parent) |
| 77 | SIGTERM to spinner | killed (escalated) | Forwarded signal, grace expiry escalates to SIGKILL; verdict REJECT |
| 78 | SIGTERM handler guest | exit 42, REJECT | Guest exit code preserved, verdict REJECT |
| 79 | SIGCHLD-IGN launcher | ok | Guest still reaped with its real status |
| 80 | parent SIGKILL | guest reaped | PDEATHSIG removes the orphaned guest |
| 81 | control-char audit path | ok | Path round-trips faithfully in JSON |
| 82 | invalid UTF-8 path | exit 1 | Refused before launch, no audit record |
| 83 | UTF-8 path | ok | Valid sequence round-trips byte-identical |
| 84 | static + dynamic target | exit 1 (hint) | Refused pre-launch with a `--dynamic` hint |
| 85 | --profile=auto (dynamic) | ok | Auto-selects the dynamic profile |
| 86 | --profile=auto (static) | ok | Auto-selects the static profile |
| 87 | --profile=bogus | exit 1 | Invalid profile value rejected |
| 88 | PDEATHSIG disarm | killed (SIGSYS) | No-seccomp guard kills a guest clearing its parent-death signal; the audit record shows -31 |
| 89 | audit anchor tip | ok | Anchor receives the committed chain tip, recomputed from the record |
| 90 | failing anchor | exit 1 | Anchor failure is operator-visible |
| 91 | relative anchor | exit 1 | Rejected pre-launch with its diagnostic, no audit record |
| 92 | anchor + --no-audit | exit 1 | Contradictory options rejected |
| 93 | parent SIGKILL (guard mode) | guest reaped | Parent-death reaping without a whitelist |
| 94 | x32 prctl disarm | killed | x32 syscall bit masked by the guard (44 = kernel without x32) |
| 95 | sandbox unit tests | unit | Parent-death decision: HUP wins over a silent pidfd (10 checks) |
| 96 | anchor + --quiet | exit 1 | Contradictory options rejected |
| 97 | symlink anchor | exit 1 | Anchor is pinned with O_NOFOLLOW; a symlink is refused |

---

## Formal Verification

The security-critical decision logic is modeled in TLA+ and checked
exhaustively with the TLC model checker. The models run in CI
(`.github/workflows/build.yml`) alongside the C tests:

| Model | What TLC proves |
|---|---|
| `SeccompProfile.tla` | Across both profiles: no anonymous executable memory, no `mprotect`-to-exec, no shared executable mapping, no file RWX; the dynamic loader's file-segment case stays allowed |
| `ProfileGenerator.tla` | The policy compiler: deny always wins, unknown syscall names are never silently dropped, oversize filters are refused, a failed generation emits no partial profile, allows are monotone, and ENOSYS fallbacks resolve to ENOSYS |
| `AuditChain.tla` | With append-only storage and the audit lock held across writes, the hash chain stays valid and only grows |
| `LayerOrder.tla` | `execve` is reachable only after `pivot_root`, and after seccomp whenever enforcement is enabled |

Run them locally (JDK required; `tla2tools.jar` is downloaded once):

```sh
cd tests/formal
java -cp tla2tools.jar tlc2.TLC -workers auto SeccompProfile.tla
java -cp tla2tools.jar tlc2.TLC -workers auto ProfileGenerator.tla
java -cp tla2tools.jar tlc2.TLC -workers auto AuditChain.tla
java -cp tla2tools.jar tlc2.TLC -workers auto LayerOrder.tla
```

The models cover the rules and their ordering, not the kernel BPF verifier
or the C parser; the emitter unit tests, the generated-profile test and the
98-scenario suite check the implementation against those rules. See
[`tests/formal/README.md`](tests/formal/README.md).

---

## Performance

Measured on native Ubuntu 26.04 LTS (kernel 7.0.0, Intel i7-11800H, 4 vCPUs,
3.8 GiB RAM), 50 samples per tool, uniform workload (a freestanding static
binary whose body is `exit_group(0)`), timed with a `getrusage` harness.
A current WSL2 run (2026-12-17, kernel `6.18.58.1-microsoft-standard-WSL2`)
measures z_jail at **4.85 ± 0.36 ms** (95% CI [4.75, 4.95], 0.84 MiB mean
peak RSS); see [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for the full
methodology and raw data.

| Metric | Value |
|--------|-------|
| Binary size | 113,816 B stripped (musl dist build, v1.2.0 release artifact); 986,520 B stripped (glibc static build) |
| Mean sandbox latency | **2.31 ± 0.56 ms** (95% CI [2.16, 2.47]) |
| Peak RSS | **1.61 MiB** |
| Lines of code (core) | 1,834 non-blank (`src` + `include`) |

### Head-to-head (same host, same methodology)

| Tool    | Latency mean ± sd | Peak RSS | Default seccomp |
|---------|-------------------|----------|-----------------|
| **Z-Jail** | 2.31 ± 0.56 ms | **1.61 MiB** | yes |
| bwrap   | 3.35 ± 0.60 ms | 2.32 MiB | no |
| nsjail  | 6.28 ± 1.48 ms    | 7.86 MiB | yes |

Under the tested conditions Z-Jail has the **smallest resident set** and the
**lowest latency** of the three process-level sandboxes. Bubblewrap performs
no seccomp filtering by default and does less setup work, yet is slightly
slower here; Z-Jail installs a seccomp whitelist, drops capabilities, and
does `pivot_root` on every run. gVisor (`runsc`) segfaults on the WSL2
kernel (see `docs/BENCHMARKS.md`) and could not be measured there; Firecracker
isolates via a microVM (VM cold-boot, a different metric) and is excluded
from the fork-to-exec table. These are single-host numbers — treat them as
relative.

> Note: earlier documented figures (~8 ms, ~4 MiB, ~130 KiB) were inaccurate
> and do not match this codebase; the numbers above were re-measured on a
> current `make` build.
> A mount-propagation bug found during benchmarking was fixed in
> `src/sandbox.c` (`MS_REC|MS_PRIVATE` before the bind mount); the recursive
> remount contributes part of the measured latency.

---

## Threat Model

### In Scope
- Arbitrary native code execution by an untrusted payload
- Escape via `chroot`, `mount`, `ptrace`, `socket`, `process_vm_writev`
- Fork bombs, CPU exhaustion (`RLIMIT_CPU`), memory exhaustion (`RLIMIT_AS`)
- File descriptor leaks across `execve`
- `setuid` / dynamic linker / `LD_PRELOAD` escalation
- seccomp filter removal or capability re-enablement

### Out of Scope
- Kernel zero-days outside the permitted syscall surface
- Hardware side channels (Spectre, Meltdown)
- Co-located VM escape via shared `/proc`, `/sys` mounts
- Network egress beyond what `CLONE_NEWNET` + blocked `socket` provides
- Resource starvation of sibling sandboxes (needs cgroup support)

### Assumptions
- Host kernel is unmodified Linux ≥ 5.4
- `clone(CLONE_NEWNS|CLONE_NEWPID|...)` succeeds (requires `CAP_SYS_ADMIN`)
- Target binary is statically linked by default; dynamically linked targets run only under the opt-in `--dynamic` profile (stage interpreter/libraries into `--root` first). Even then, anonymous executable memory and `mprotect`-to-exec are banned; only direct file-backed private mappings may be executable
- `--self-hash=<hex>` is configured in production deployments

---

## Documentation

| File | Description |
|------|-------------|
| `README.md` | This file |
| `docs/ARCHITECTURE.md` | Architecture overview |
| `docs/SANDBOX.md` | Layer-by-layer sandbox internals |
| `docs/SECCOMP.md` | seccomp-BPF whitelist design |
| `docs/AUDIT_SCHEMA.md` | Audit JSON schema reference |
| `docs/THREAT_MODEL.md` | Security assumptions and scope |
| `docs/BLAKE2B.md` | BLAKE2b implementation details |
| `docs/BENCHMARKS.md` | Performance benchmarks |
| `docs/BUILD.md` | Build instructions |
| `tests/formal/README.md` | Four TLA+ models and how to run TLC |
| `tools/README.md` | `seccomp-profile-generator` policy format and outputs |
| `_benchmarks/reports/kernel_matrix_20261219/REPORT.md` | 98/98 matrix on Ubuntu 22.04 / 24.04 / 26.04 kernels |
| `docs/adr/` | Architecture Decision Records (5 docs) |
| `man/z_jail.1` | Man page |
| `SECURITY.md` | Security policy, reporting and acknowledgments |
| `RELEASE-SIGNING.md` | minisign release key and apt GPG key fingerprints |
| `CONTRIBUTING.md` | How to contribute |
| `CHANGELOG.md` | Release history |
| `ROADMAP.md` | Future plans (single source for the roadmap) |

---

## Research

- Z. Salah, A. Y. Abdelkafy, M. A. Shaaban, A. A. Mohamed,
  "Z-Jail: A Lightweight Multi-Layer Sandbox for Auditable Native Code
  Execution on Linux", IEEE NILES 2026 (8th Novel Intelligent and Leading
  Emerging Sciences Conference), Nile University, Giza, Egypt, October 2026.

## Roadmap

### v1.2.0 (current)
- Seven ordered isolation layers
- BLAKE2b-256 content fingerprinting
- Audit JSON output with `append_only` tracking and `fdatasync` durability
- seccomp-BPF jump offset validation (fail closed on overflow)
- `--no-audit` flag to disable audit file creation
- Parent-death protection re-armed after the credential drop and rechecked
  through a pidfd plus a pipe-HUP detector; a minimal guard keeps a
  no-whitelist guest from disarming it
- `--audit-anchor=<cmd>` external trust anchor for the audit chain tip
- `STATIC=1` glibc static-PIE default; `STATIC=musl` small dist build
- minisign release signing (offline, manual)
- 98 test scenarios (indexed 0-97) + 45 seccomp unit checks (22 emitter + 23 filter)
- `--dynamic` profile (`dynamic-v1`) for dynamically linked targets
- man page, completions (bash, zsh, fish)
- seccomp robustness benchmark

### v2 (planned)
- External seccomp policy file (JSON or BPF source)
- Custom namespace flags per sandbox instance
- Configurable syscall whitelist via CLI
- Performance profiling hooks for CI integration
- Fuzz integration (oss-fuzz / libFuzzer)

---

## Status

[![build](https://github.com/Division-36/Z-Jail/actions/workflows/build.yml/badge.svg)](https://github.com/Division-36/Z-Jail/actions/workflows/build.yml)
[![coverage](https://github.com/Division-36/Z-Jail/actions/workflows/coverage.yml/badge.svg)](https://github.com/Division-36/Z-Jail/actions/workflows/coverage.yml)

---

## License

**MIT** — see `LICENSE` for the full text.

---

*Z-Jail was built on WSL2 (Kali Linux, GCC 15.3.0), targeting Linux 5.4+.*
*Maintained by [Division-36](https://github.com/Division-36). Report issues at the [issue tracker](https://github.com/Division-36/Z-Jail/issues).*

--- 
## Support

<a href="https://www.cppdepend.com/" target="_blank">
  <img src="https://www.cppdepend.com/images/cppdepend-logo.png" alt="CppDepend Logo" width="200">
</a>

Z-Jail is supported by [CppDepend](https://www.cppdepend.com/).
