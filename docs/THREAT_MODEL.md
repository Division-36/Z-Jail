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
- Out of scope (inherent): tampering by root / `CAP_LINUX_IMMUTABLE`, which can
  clear the append-only flag and recompute a self-consistent chain. This
  requires an external trust anchor (off-host signing or remote forwarding),
  which is outside the zero-dependency design.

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
  child; a guest running without seccomp can clear it, so orphan
  protection is stated for seccomp-enforced and pre-exec guests
- Defaults are insecure: integrity pinning is OFF unless `--self-hash` is given, `--no-audit` is permitted, and there is no fail-closed production profile; production MUST set `--self-hash` and deny `--no-audit`
- Sandbox manager (privileged parent, audit emitter) is fully trusted; its compromise voids all guest and audit guarantees; no manager sandboxing exists
