# Formal models (TLA+ / TLC)

Small, test-scoped models of Z-Jail's security-relevant decision logic.
They complement — never replace — the C unit tests (`tests/*_unit_test.c`,
`seccomp_filter_test.c`) and the 67-scenario integration suite: the models
check *properties of the rules*, the C tests check *the code that encodes
them*, including the actual generated BPF (`seccomp_emitter_test.c`).

| Model | Mirrors | Properties |
|---|---|---|
| `SeccompProfile.tla` | mmap/mprotect arg rules in `src/seccomp_bpf.c` (both profiles) | No anonymous exec, no mprotect-to-exec, no shared mmap, no file RWX — in either profile; loader file-exec case allowed under dynamic |
| `AuditChain.tla` | hash chain in `src/audit.c` | While append-only is enforced: chain valid and prefix-monotonic. `AuditChainCounterexample.cfg` (flag cleared) is *expected to fail* — the documented root residual |
| `LayerOrder.tla` | child pipeline in `src/sandbox.c` | Exec implies pivot done, and seccomp done whenever enforcement is on; stage history is monotone |

Abstraction honesty: finite input spaces, perfect-hash abstraction for the
audit chain, kernel flag bits outside the modeled masks quantified away.
Discrepancies between a model and the C rules are bugs to fix in whichever
side is wrong — keep them in sync when rules change.

## Running TLC

Needs a JDK and `tla2tools.jar` (not committed; download once, e.g.
`https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar`):

```sh
cd tests/formal
java -cp tla2tools.jar tlc2.TLC -workers auto SeccompProfile.tla
java -cp tla2tools.jar tlc2.TLC -workers auto AuditChain.tla
java -cp tla2tools.jar tlc2.TLC -workers auto LayerOrder.tla
```

Each run should report `No error has been found` over its full finite
state space (hundreds to a few thousand states).
