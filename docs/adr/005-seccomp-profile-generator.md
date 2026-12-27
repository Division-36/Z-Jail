# ADR 5: seccomp-profile-generator (declarative policy compiler)
## Context
The two shipped profiles are hand-written C tables in `src/seccomp_bpf.c`.
Users who need a different syscall surface (networking, no-exec, ...) must
edit C and rebuild. The ecosystem offers three answers: runtime libraries
(libseccomp), declarative profile formats (OCI JSON, systemd `@sets`,
Firejail keep/drop lists, Kafel), and tracer-based generators
(strace/sysdig/eBPF -> allowlist). Tracing alone misses error paths and
fallback probes (clone3/faccessat2 need ENOSYS, not EPERM), and no existing
generator proves its output fits the classic-BPF limits.
Our emitter (`include/seccomp_bpf.h`) expresses only EQ / MASKED_EQ / NE
argument checks (32-bit, plus full-64 zero-high), max 6 arg rules per entry,
forward jumps <= 255, <= 4096 instructions enforced by the kernel.
## Decision
- Build a separate tool, `seccomp-profile-generator`: a declarative policy
  compiler. Users pick intent (named syscall groups, per-syscall allow/deny,
  argument constraints, default action); the tool emits the profile.
- Canonical output is OCI-compatible JSON. The C table for z_jail's emitter
  is derived from the same internal model by the same tool, so the shipped
  binary stays zero-dependency and build-time-only: no JSON parser runs in
  the launcher in v1.
- Inputs: a small text authoring format plus OCI JSON import.
- Semantics: deny-by-default; deny wins over allow (overlaps are reported);
  the ENOSYS-fallback preset is a first-class option.
- Argument operators are restricted to what the emitter can express
  (EQ, NE, MASKED_EQ); LT/LE/GT/GE are a hard generate-time error, never a
  silent approximation.
- Every named syscall must resolve on the target architecture or generation
  fails by name. Output is deterministic and canonical (sorted; same input
  -> same bytes), and the instruction budget is checked at generation time.
- Architectures: x86_64 first, aarch64 next (name tables vendored).
- The generator's decision logic is modeled in TLA+
  (`tests/formal/ProfileGenerator.tla`) before the C tool is written, and
  TLC runs it in CI alongside the existing specs.
- Tracing (strace/eBPF -> names) is a later front-end feeding the same
  declarative core, not the core itself.
## Consequences
+ Users tailor the syscall surface without editing C
+ One model, two outputs (OCI JSON for runtimes, C table for z_jail)
+ Generation errors are loud and named; no silent drops or oversize filters
- Two artifacts to keep in sync (user-authored text format + JSON import)
- Generated profiles need the same VM-level verification as hand-written ones
