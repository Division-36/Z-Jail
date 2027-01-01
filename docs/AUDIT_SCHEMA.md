# Audit Schema

Version: `z-jail.audit/v1`

## Format

Single-line JSON written to `build/audits/<name>.audit.json`.

## Fields

| Field | Type | Description |
|-------|------|-------------|
| schema | string | `"z-jail.audit/v1"` |
| build_id | string | `"Z-Jail/1.3.0"` |
| timestamp | int64 | Unix epoch seconds |
| duration_ns | int64 | Elapsed runtime (monotonic clock delta) in ns |
| executable | string | Path to the target binary |
| verdict | string | `DETERMINISTIC`, `REJECT`, or `UNCERTAIN` |
| exit_code | int | Child exit code (or -signal; -1 when the child status could not be obtained) |
| sandbox.seccomp_filter | string | `"whitelist-v1"`, `"dynamic-v1"`, or `"guard-v1"` (no syscall whitelist; only the minimal PDEATHSIG guard is installed) |
| sandbox.seccomp_whitelist_size | int | Number of whitelist entries |
| sandbox.seccomp_arg_rules_size | int | Number of arg-restricted rules |
| sandbox.timeout_sec | int | CPU limit applied (`--timeout-sec`) |
| sandbox.as_limit_mb | int | Address-space limit applied (`--as-mb`) |
| sandbox.namespaces | array | `["mount","pid","net","ipc","uts"]` |
| sandbox.pivot_root | string | Root directory path |
| sandbox.no_new_privs | bool | Always `true` |
| sandbox.capabilities_dropped | bool | Always `true` |
| content_fingerprint | string | BLAKE2b-256 hex of the staged in-jail target (equals `b2sum -l 256` of that file) |
| append_only | bool | `true` if `FS_APPEND_FL` (`chattr +a`) was applied to the audit file |
| prev_hash | string | BLAKE2b-256 hex of the previous record line; 64 zeros for the first (genesis) record |

## Integrity

The audit trail is hardened with three dependency-free mechanisms:

- **Canonical fingerprint.** `content_fingerprint` is the standard BLAKE2b-256
  of the staged in-jail target file and is byte-for-byte reproducible with
  `b2sum -l 256 <file>`. Any external tool can verify it independently.

- **Hash chain (`prev_hash`).** Each record commits to the previous one:
  `prev_hash = BLAKE2b-256(previous JSON line, without the trailing newline)`.
  The first record uses an all-zero genesis anchor. A verifier walks the file
  from the genesis and recomputes each line's digest; deletion, reordering, or
  in-place edits of any interior record break the chain and are detected.

- **Append-only storage.** Parent components are walked from a pinned dirfd
  (each `O_NOFOLLOW`), the final file opens with
  `openat2(RESOLVE_NO_SYMLINKS)` or `O_NOFOLLOW`, and the file is marked
  append-only (`FS_APPEND_FL`, i.e. `chattr +a`).
  Truncation and in-place overwrite then fail with `EPERM` for the owner; only
  a principal holding `CAP_LINUX_IMMUTABLE` can clear the flag.

### Verifying a trail

```sh
python3 - <<'PY'
import json, hashlib, sys
prev = '0'*64
for line in open('build/audits/<name>.audit.json'):
    line = line.rstrip('\n')
    if not line: continue
    assert json.loads(line)['prev_hash'] == prev, 'chain broken'
    prev = hashlib.blake2b(line.encode(), digest_size=32).hexdigest()
print('chain OK')
PY
```

### External anchor (`--audit-anchor=<cmd>`)

With `--audit-anchor=<cmd>`, after each record is written and synced the
parent runs `<cmd> <tip-hash> <audit-path>` directly (no shell), where
`<tip-hash>` is the digest of the record just written — the `prev_hash`
the next record will carry. Anchors are delivered in chain order (the
audit flock is held across write and anchor). The command must be an
absolute path to a regular executable owned by the effective uid and not
group/world-writable; anything else is refused before launch, as are the
combinations with `--no-audit` and `--quiet`. The path is resolved once
with `O_PATH|O_NOFOLLOW` and that fd is what gets executed, so renaming a
substitute over the path later cannot redirect it. A non-zero anchor exit
makes the run exit 1 even though the local record is durable. The external
store receiving the tips is operator infrastructure; comparing the local
chain tip against the anchored sequence detects a locally recomputed
chain.

### Residual limitation

The chain is tamper-evident relative to an externally anchored tip: a
privileged adversary (root) holds `CAP_LINUX_IMMUTABLE`/`CAP_DAC_OVERRIDE`, can
clear `+a`, and can recompute a self-consistent local chain. Without an
external anchor that rewritten chain is indistinguishable from the local
file alone.
