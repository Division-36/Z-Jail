# Formal models

Three small TLA+ models, checked with TLC. They state the rules;
the C tests prove the code follows them (emitter/unit tests plus the
scenario suite).

| Model | Verified property |
|---|---|
| `SeccompProfile.tla` | In both profiles: no anonymous exec, no `mprotect`-to-exec, no shared mmap, no file RWX. Under `dynamic-v1` the loader's file-segment case is allowed |
| `AuditChain.tla` | With append-only enforced and writers serialized by the audit lock, the chain stays valid and only grows |
| `LayerOrder.tla` | `execve` is reachable only after `pivot_root`, and after seccomp whenever enforcement is on |

Run them (needs a JDK and `tla2tools.jar`, downloaded once, not committed):

```sh
cd tests/formal
java -cp tla2tools.jar tlc2.TLC -workers auto SeccompProfile.tla
java -cp tla2tools.jar tlc2.TLC -workers auto AuditChain.tla
java -cp tla2tools.jar tlc2.TLC -workers auto LayerOrder.tla
```

All three finish with `No error has been found`. Keep the models in sync
with `src/seccomp_bpf.c`, `src/audit.c` and `src/sandbox.c` when the rules
change.
