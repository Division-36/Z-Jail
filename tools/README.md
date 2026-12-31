# seccomp-profile-generator

A declarative compiler from a small text policy to a seccomp profile:
OCI-compatible JSON and/or a C table for Z-Jail's emitter
(`src/seccomp_bpf.c`). Input may also be an OCI JSON profile (detected
by a leading `{`): single-arch, arg ops limited to EQ/NE/MASKED_EQ,
ERRNO(38) entries become ENOSYS fallbacks. Deny-by-default; deny wins
over allow; unknown names, architectures or operators are hard errors.
Decision logic is modeled in `tests/formal/ProfileGenerator.tla`
(ADR 005).

## Build and test

```sh
make -C tools            # build
make -C tools test       # end-to-end checks (test_generator.sh)
bash tools/gen-syscall-table.sh   # regenerate syscalls_x86_64.inc
```

## Usage

```
seccomp-profile-generator <policy> [--json FILE|-] [--c FILE] [--quiet]
```

At least one output is required. `--json -` writes JSON to stdout.
The tool prints an instruction estimate to stderr; generation fails if
the estimate exceeds the kernel's 4096-instruction filter limit.

## Policy format

Line-based; `#` starts a comment. Directives:

```
arch x86_64                  # or aarch64; required, once, first directive
default kill                 # or: default errno <n>   (required stance)
preset enosys                # clone3/faccessat2 -> ENOSYS(38)
group basic-io file-system   # named groups (below)
allow read write             # plain allows (several names)
allow mmap arg3 eq 0x22 arg2 mask 0x4 0x0
deny ptrace process_vm_writev
```

- `allow` takes one or more syscall names. Argument conditions may
  follow a single name: `argN op value`, repeated. Conditions on a
  multi-name line are an error (split the line).
- Operators: `eq` (==), `ne` (!=), `mask <mask> <expected>`
  ((arg & mask) == expected), `eq64` (== with the high 32 bits also
  required to be zero). `argN` is 0..5. Values are 32-bit (C emitter
  width); JSON carries the same values.
- `deny` takes names only. A denied syscall is never emitted, even if
  also allowed (deny wins; overlaps are warned about on stderr).
- `default allow` is rejected in v1 (deny-subtract mode is phase 2).

Groups (v1): `basic-io`, `file-system`, `process`, `memory`, `signal`,
`time`, `ipc`, `network`. Group membership is a plain allow; an explicit
arg-ruled `allow` for the same syscall adds alternatives evaluated
before the unconditional entry (and a warning notes the shadowing).

## Outputs

JSON follows the OCI runtime-spec seccomp object: `defaultAction`,
`defaultErrnoRet`, `architectures`, and `syscalls[]`. For
`SCMP_CMP_MASKED_EQ`, `value` is the mask and `valueTwo` the expected
result — `(arg & value) == valueTwo` (libseccomp `datum_a`/`datum_b`;
note the field order, it is a long-standing interop trap).

How the internal operators map to OCI:

| Internal | Text rule | OCI JSON |
|---|---|---|
| `OP_EQ` (low 32 bits) | `eq v` | `SCMP_CMP_MASKED_EQ` mask `0xffffffff`, expected `v` |
| `OP_EQ64` (high word zero) | `eq64 v` | `SCMP_CMP_EQ` with `value = v` |
| `OP_MASK` | `mask m v` | `SCMP_CMP_MASKED_EQ` mask `m`, expected `v` |
| `OP_NE` (low 32 bits) | `ne v` | `SCMP_CMP_NE` (see caveat) |

An all-ones mask (`mask 0xffffffff v`) folds to `eq v` on input, matching
the JSON importer. `eq64` is not arbitrary 64-bit equality: the BPF only
adds a "high word == 0" check, so the constant must fit in u32; larger
values are rejected rather than truncated.

`OP_NE` caveat: OCI `SCMP_CMP_NE` compares all 64 bits while the C profile
checks only the low 32 bits, so a JSON profile can be more permissive than
its C table for 64-bit arguments. The tool warns on both export and import;
there is no single-comparator OCI encoding of a low-32-bit `!=`.

The C output is a self-contained translation unit defining
`gen_profile[]`, `gen_profile_size` and `gen_arg_rules_size`. Compile
it and link with `src/seccomp_bpf.c` built with
`-DZJAIL_GENERATED_PROFILE` to use `apply_generated_profile()` (the
path `tests/gen_profile_test.c` exercises). The emitter is
allow-or-kill, so `--c` with the ENOSYS preset active is refused
rather than silently approximated.

## Limits

- One architecture per policy (x86_64 or aarch64; the `arch` directive
  must come first). Names are canonical (x86_64 header names); known
  renames resolve per arch (`newfstatat`/`fstatat`). A group member that
  does not exist on the target architecture is skipped with a warning;
  an explicitly named syscall that does not resolve is a hard error.
  Tables live in `syscalls_<arch>.inc` (regenerate with
  `gen-syscall-table.sh <arch>`).
- Max 6 conditions per alternative, max 8 alternatives per syscall
  (the emitter's `arg_rules[6]` shape).
- Tracing is a separate front-end (`strace2policy.py`): plain or
  pid-prefixed strace lines -> policy skeleton; error paths, ENOSYS
  fallbacks and argument rules stay manual afterwards.

See `example.policy` for a policy modeled on the shipped static
profile, and `docs/SECCOMP.md` for the profiles themselves.
