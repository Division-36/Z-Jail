# Changelog

## [1.3.0] - 2027-01-02

### Added
- `seccomp-profile-generator` (`tools/`): a declarative policy compiler from a
  small text format or OCI JSON to OCI JSON and/or a C table for the emitter,
  with x86_64 and aarch64 syscall tables, named groups, argument rules
  (`eq`/`ne`/`mask`/`eq64`), an ENOSYS-fallback preset, deterministic output
  and instruction-budget checks.
- `tools/strace2policy.py`: tracing front-end that turns `strace` output into a
  reviewable policy skeleton.
- `ProfileGenerator.tla`: fourth TLA+ model covering the compiler's decision
  logic (6,912-state TLC run); a new `docs/FORMAL_VERIFICATION.md` guide.
- Signed apt repository (`packaging/apt/`, published on GitHub Pages), a
  Debian `.deb` builder, an Alpine `APKBUILD`, a published Ruby gem, a
  scratch-based container image on GHCR, a Homebrew tap and a verified Nix
  flake.
- A visible stderr warning when seccomp filtering is off (only the
  parent-death guard is active).

### Changed
- Release workflow builds and attaches the wheel, gem and `.deb` alongside the
  tarball, with basename-only `SHA256SUMS` entries that verify in a flat
  download directory.
- README gains a Formal Verification section, a package/channel table and
  corrected self-hash/version wording; the duplicated roadmap now points at
  `ROADMAP.md` as the single source.
- CI runs `make check` (version-manifest consistency) and the generator tests.

### Fixed
- Generator OCI round-trip: preserve the 64-bit `SCMP_CMP_EQ` vs 32-bit
  `OP_EQ`/`OP_EQ64` distinction; omit empty allow groups; fold all-ones masks;
  warn on the 32-bit `NE` vs 64-bit OCI mismatch. Reported and fixed with
  regression tests by **Yang Wang (ISCAS)**
  `<wangyang25@otcaix.iscas.ac.cn>` (issue #3, PR #4).
- Audit append-only warning names the real path; `make CFLAGS=...` keeps the
  internal flags; zsh `--self-hash` completion takes an argument; executable
  bits on directly-invoked scripts; flake installs under the correct prefix;
  `.shellcheckrc` uses shellcheck's format; `hash_known.py` vectors match the
  C tests.

### Security
- The shipped `z_jail` runtime behavior is unchanged from the audited 1.2.0
  profiles; the new generator and packaging are additive tooling. A bare
  invocation still installs only the parent-death guard and now says so
  explicitly.

## [1.2.0] - 2026-12-21

### Added
- `--dynamic` seccomp profile (`dynamic-v1`) for dynamically linked
  targets; stage with `scripts/stage-dynamic.sh`.
- Runtime limit flags `--timeout-sec` and `--as-mb` (bounded, validated),
  recorded in audit records.
- `--profile=auto` selects the enforced profile from the target's
  `PT_INTERP` segment; static enforcement of a dynamic target stops
  before launch with a hint to use `--dynamic`.
- `--audit-anchor=<cmd>` external trust anchor: after each synced audit
  record the parent delivers the committed chain tip to an operator
  command (fd-pinned and validated executable; failure exits 1).
- 80 new scenarios (98 total), unit tests for util/audit/emitter/sandbox,
  and TLA+ models in `tests/formal/`; sanitizer/analyzer checks in CI plus
  a gated coverage job (`scripts/run_coverage.sh`, 70% per-file minimum).

### Updated
- `prlimit64` argument check covers the full 64-bit value.
- Version is sourced from the top-level `VERSION` file (1.2.0); the dist
  tarball is named from it and ships a stripped static-PIE binary.
- Child fd scrub scans `/proc/self/fd`; capability drop also clears
  supplementary groups and the bounding set, with locked securebits.
- Parent-death protection: `PR_SET_PDEATHSIG` is re-armed after the
  credential drop (the kernel clears it on `setuid`) and rechecked through
  a pidfd plus a pipe-HUP detector, and a minimal guard still kills
  `prctl(PR_SET_PDEATHSIG)` attempts when no whitelist is enforced (the
  x32 syscall bit is masked).
- Audit records report the active filter (`whitelist-v1`/`dynamic-v1`/
  `guard-v1`) with its rule counts and applied limits. Writers are
  serialized with `flock`; an enabled audit write failure exits 1.
- The dist tarball is the musl static-PIE build; the release workflow
  checks the tag against `VERSION`, runs the suite, and asserts the
  artifact before publishing.
- Both dynamic `mmap` alternatives require `MAP_SHARED` clear.
- Release workflow runs smoke + standalone tests before packaging.

## [v1.1.0] - 2026-07-25

### Security
- **Critical:** Fixed seccomp-BPF jump offset miscompilation (SJOM)
  - Conditional jumps exceeding 8-bit field (max 255) were silently clamped
  - At 86 syscalls, arch-check lands on RET ALLOW instead of RET KILL
  - Fix: bounds check returns -1 on overflow, tool refuses to run
  - Commit: 9d96132

### Added
- seccomp filter unit test (`tests/seccomp_filter_test.c`)
- Full native benchmark script (`_benchmarks/full_native_benchmark.sh`)
- VM benchmark runner (`_benchmarks/run_benchmark_vm.ps1`)
- THREAT_MODEL documentation
- ADR-004: seccomp whitelist strategy

### Changed
- Removed Truthimatics module (include/truthimatics.h, src/truthimatics.c)
- Expanded seccomp whitelist-v1 for modern glibc
- Aligned docs with measured build (81 KiB / 33 KiB / 800 SLOC)
- Reverted license to MIT

### Fixed
- Benchmark harness: apt lock wait, bwrap root under /tmp, timeout guards
- nsjail VM execution: --disable_clone_newuser
- Test runner: stdin redirect from /dev/null
- Stale 'Axiom-Jail' identity in benchmark reports

---

## [v1] - 2026-06-04

### Added
- Seven ordered isolation layers: rlimits, fd scrub,
  PR_SET_DUMPABLE, pivot_root, NO_NEW_PRIVS, cap drop,
  seccomp-BPF
- BLAKE2b content fingerprinting (RFC 7693)
- BPF whitelist with 24 syscalls + arg restrictions for mmap, mprotect, prlimit64
- Audit JSON output (`z-jail.audit/v1`)
- `--quiet`, `--help`, `--version` CLI flags
- install / uninstall / dist Makefile targets
- check / valgrind-check targets
- CI workflows: build, coverage, fuzz, lint, weekly, release
- bash, zsh, and fish shell completions
- Man page (`man/z_jail.1`)
- ADR documents (001–004)
- 18 test scenarios (standalone + sandbox)
- Release signing placeholder

### Changed
- Project renamed from Axiom-Jail to Z-Jail
- Rewritten BPF filter: KILL at end, nr chaining, arg jumps to KILL
- Test infrastructure: proper exit-code capture, standalone seccomp test
- Sandbox: setuid/setgid before capset fix
- Clone error handling: exit code 125, pipe fd leak fix

### Documentation
- README with architecture diagram, comparison table, layer descriptions
- docs/: ARCHITECTURE, SANDBOX, SECCOMP, AUDIT_SCHEMA, THREAT_MODEL,
  BLAKE2B, BENCHMARKS, BUILD
- Git hooks, Dockerfile

---

~135 commits across 6 weeks. Zero external dependencies, ~81 KiB binary.
