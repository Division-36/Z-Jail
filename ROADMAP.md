# Roadmap

## v1.3.0 (current)
- `seccomp-profile-generator` (text/OCI-JSON policy -> OCI JSON + C table), x86_64/aarch64 tables, `strace2policy` front-end, `ProfileGenerator.tla`
- Signed apt repository + `.deb`, Ruby gem, GHCR scratch image, Homebrew tap, Nix flake, Alpine recipe
- Formal verification guide; unsafe-mode warning; release/CI hardening

## v1.2.0
- Seven ordered isolation layers
- BLAKE2b-256 content fingerprinting
- Audit JSON output (`z-jail.audit/v1`) with `append_only` tracking and `fdatasync` durability
- seccomp-BPF jump offset validation (fail closed on overflow)
- `--no-audit` flag to disable audit file creation
- Parent-death protection re-armed after the credential drop, rechecked via pidfd + pipe HUP, and guarded against guest disarming
- `--audit-anchor=<cmd>` external trust anchor for the audit chain tip
- `STATIC=1` glibc static-PIE default; `STATIC=musl` small dist build
- minisign release signing (offline, manual)
- 98 test scenarios (indexed 0-97) + 45 seccomp unit checks (22 emitter + 23 filter) (+ ASan/UBSan, analyzer, coverage gate, TLC models in tests/formal)
- `--dynamic` profile for dynamically linked targets
- man page, shell completions (bash, zsh, fish)
- seccomp robustness benchmark (`_benchmarks/seccomp_robustness/`)
- CI: build, gated coverage, lint, deps, release; CodeQL via GitHub default setup (c-cpp, python, ruby)

## v2 (planned)
- seccomp policy configuration via external JSON file
- Custom namespace flags per sandbox instance (`--CLONE_NEWNS`, `--no-net`, etc.)
- Configurable syscall whitelist entries at runtime
- Profile generator: an exact low-32-bit `NE` encoding and full 64-bit argument constants (the 32/64-bit `SCMP_CMP_NE` gap is currently warned and documented)
- Per-sandbox rlimits (CPU and address-space limits are already configurable
  via `--timeout-sec`/`--as-mb`; NOFILE and NPROC remain fixed)
- Performance profiling hooks for CI latency tracking
- Fuzz integration (oss-fuzz / libFuzzer)

## v3 (stretch)
- User namespace support (rootless operation)
- Landlock LSM integration
- seccomp notify (SECCOMP_IOCTL_NOTIF_RECV) for dynamic policy
- BPF CO-RE for cross-kernel seccomp portability

## Paper controls backlog (CCGrid submission; unplanned unless adopted)
- F1 harness-side default-deny egress + dependency scoping (operator guidance)
- F2 minimal-runtime routing guidance for capable agents (operator guidance)
- F4 control-group (cgroup) v2 per-instance caps + kill-on-budget + accounting
- F5 off-host audit tip commitment (blocking commit, loss window, fail-closed forwarder, `--no-audit` forbidden; key custody off-host)
- F6b descriptor-pinned execution + fail-closed expected-digest production profile + manager minimization
- F7 evaluation hygiene (refusal scoping, trajectory monitoring, forensic models, attribution channel)
