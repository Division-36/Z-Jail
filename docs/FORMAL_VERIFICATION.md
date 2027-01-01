# Formal Verification

Z-Jail checks the security-critical decision logic with
[TLA+](https://lamport.org/tla.html) and the TLC model checker, alongside the
C unit tests and the 98-scenario suite. The models are small, finite
abstractions of the rules; they prove the *logic*, while the C tests prove the
implementation follows it.

## What is modeled

The specifications live in [`../tests/formal/`](../tests/formal/).

| Model | Question it answers |
|---|---|
| `SeccompProfile.tla` | Do the static and dynamic seccomp rules ever allow anonymous executable memory, `mprotect`-to-exec, shared executable mappings, or file RWX? Is the dynamic loader's file-segment case still reachable? |
| `ProfileGenerator.tla` | Does the policy compiler resolve allow/deny/ENOSYS/argument rules correctly for every abstract architecture and rule combination? |
| `AuditChain.tla` | Under append-only storage and the audit lock, can the BLAKE2b hash chain become invalid or be rewritten? |
| `LayerOrder.tla` | Is `execve` reachable only after `pivot_root`, and after seccomp whenever enforcement is enabled? |

`ProfileGenerator.tla` is the newest model and covers the decision logic of
`tools/seccomp-profile-generator`: deny always wins, unknown syscall names are
never silently dropped, oversize filters are refused, a failed generation
emits no partial profile, the allow set is monotone, and ENOSYS fallback
entries resolve to ENOSYS. After generalizing the fallback from a single
preset switch to a per-syscall set, TLC explored 6,912 distinct states with
no error.

## Running the models

A JDK is required. Download `tla2tools.jar` once (it is not committed):

```sh
cd tests/formal
curl -sL -o tla2tools.jar \
  https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
for m in SeccompProfile ProfileGenerator AuditChain LayerOrder; do
  java -cp tla2tools.jar tlc2.TLC -workers auto "$m.tla"
done
```

Each model finishes with `No error has been found`. The same loop runs in
CI in `.github/workflows/build.yml`.

## Scope and limits

The models deliberately abstract away:

- the Linux kernel's actual BPF verifier and seccomp implementation;
- the C parser, JSON parser and byte emission in the generator;
- architecture-specific syscall numbers (represented by abstract tokens);
- concurrency outside the audit lock.

Those layers are covered by other means:

- `tests/seccomp_emitter_test.c` and `tests/gen_profile_test.c` inspect the
  real BPF instructions emitted by `src/seccomp_bpf.c`;
- `tests/seccomp_filter_test.c` installs real filters with intercepted
  `prctl` and exercises allow/deny behavior;
- `tests/run_tests.sh` runs 98 end-to-end scenarios as root;
- the Ubuntu kernel matrix runs the suite on 5.15, 6.8 and 7.0 kernels.

When a rule in `src/seccomp_bpf.c`, `src/audit.c`, `src/sandbox.c` or
`tools/seccomp-profile-generator.c` changes, update the matching TLA+ model
in the same change.
