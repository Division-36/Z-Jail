# ADR 1: No External Dependencies
## Context
libseccomp, libcap, libcrypto are common for sandboxing.
## Decision
Hand-roll BPF, capabilities, BLAKE2b to minimize supply chain risk and binary size.
## Consequences
+ No linking issues, small binary (~81 KiB unstripped, ~33 KiB stripped)
- More code to maintain and audit

Note (2026-12-28): the sizes above are the v1 figures and are kept as
the historical record. Current sizes (v1.2.0): 216,920 B unstripped /
113,816 B stripped (musl dist build). The decision is unchanged.
