# Threat Model

## In scope
- Arbitrary native code execution by untrusted payload
- Escape via chroot, mount, ptrace, socket, process_vm_writev
- Fork bombs, CPU exhaustion (RLIMIT), memory exhaustion (RLIMIT_AS)
- File descriptor leaks across execve
- setuid / dynamic linker / LD_PRELOAD escalation
- seccomp filter removal or capset re-enablement

## Audit trail integrity
Post-execution tampering with the audit record is a distinct attack surface
(the record is written after the child exits). Mitigated with dependency-free
mechanisms (see `docs/AUDIT_SCHEMA.md`):
- In-scope, mitigated: in-place record edits and truncation (append-only
  `chattr +a`); deletion / reordering of interior records (hash chain,
  detectable by an external verifier); symlink redirection of any audit
  path component (pinned dirfd walk, `O_NOFOLLOW`/`RESOLVE_NO_SYMLINKS`
  final open); non-owner writers (DAC 0600).
- External anchor (opt-in `--audit-anchor=<cmd>`): after each record is
  written and synced, the chain tip is delivered to an operator-supplied
  command (`<cmd> <tip-hash> <audit-path>`, no shell). The command's path
  is resolved once with `O_PATH|O_NOFOLLOW`, the fd is validated (regular
  file, effective-uid owner, not group/world-writable) and that same fd is
  executed (`execveat AT_EMPTY_PATH`), so a path rename during the guest's
  lifetime cannot substitute the program. A recomputed local chain then
  conflicts with the tips already delivered off-host. A failing anchor
  exits 1. The anchor endpoint itself is an operator-trusted component
  outside the guest's reach.
- Residual: tampering by root / `CAP_LINUX_IMMUTABLE` can clear the
  append-only flag and recompute a self-consistent local chain; without an
  external anchor that rewritten chain is indistinguishable locally.

## Out of scope
- Kernel zero-days, including via the allowed syscall surface, and host/hypervisor bugs
- Hardware side channels (Spectre, Meltdown)
- Co-located container breakout via shared /proc, /sys mounts (the sandbox mounts no /proc or /sys of its own; shared-host mounts are out of scope either way)
- Network egress beyond what `CLONE_NEWNET + no socket` provides; harness/host-operated egress on the guest's behalf (registry/cache proxy, metadata endpoints, model-API server-side fetch) is outside guest seccomp coverage entirely
- Resource starvation of sibling sandboxes (requires kernel cgroup support)
- Audit-trail tampering by the host superuser (root); see above
- Rootfs staging symlink/filename races and check-then-execute TOCTOU without descriptor-pinned execution
- Covert channels (timing, exit codes, resource usage)

## Assumptions
- Host kernel is unmodified Linux ≥ 5.4, x86_64 only; other arches/kernels unmeasured
- `clone(CLONE_NEWNS|CLONE_NEWPID|...)` succeeds (requires CAP_SYS_ADMIN
  in the initial namespace; no user-namespace/rootless path yet)
- Default profile targets statically linked binaries (mprotect restricted to non-EXEC); the opt-in `--dynamic` profile additionally requires the staged root to stay read-only for the guest
- `--self-hash=<hex>` is configured in production deployments
- Parent-death handling uses `PR_SET_PDEATHSIG=SIGKILL` armed in the
  child and re-armed after the credential drop (the kernel clears it on
  `setuid`), followed by a pidfd poll and a pipe check: the parent holds
  the pipe's write end until exit, and `exit_files` publishes POLLHUP
  before the kernel consumes the parent-death signal, so a parent dying
  during setup is detected (the pidfd alone becomes readable only after
  that read). The seccomp profiles contain no `prctl`, and without
  seccomp a minimal guard filter kills any guest `PR_SET_PDEATHSIG`
  attempt (masking the x32 syscall bit), so the guest cannot disarm its
  own parent-death protection in any mode
- Defaults are insecure: integrity pinning is OFF unless `--self-hash` is given, `--no-audit` is permitted, and there is no fail-closed production profile; production MUST set `--self-hash` and deny `--no-audit`
- Sandbox manager (privileged parent, audit emitter) is fully trusted; its compromise voids all guest and audit guarantees; no manager sandboxing exists
