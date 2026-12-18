# Real-program isolation and performance run

Date: 2026-12-18. Measured code: `8d82300` (the commit the z_jail binary was
built from). This report was first committed at `41e3275` and revised after
an independent review; the measured binary is pinned by hash below.

## Environment

| Field | Value |
|---|---|
| Host / OS | Kali Rolling on WSL2 |
| Kernel | `6.18.58.1-microsoft-standard-WSL2` (`CONFIG_X86_X32_ABI=y`) |
| CPU | 11th Gen Intel Core i7-11800H @ 2.30 GHz, 16 logical CPUs |
| Memory | 7,807 MiB |
| CPU governor | n/a (WSL2) |
| glibc | 2.43-7 |
| Hostname | `Hossam-Ahmed` |
| z_jail measured binary | BLAKE2b-256 `d0b1129a69eeab4676a160b1d687ff54d6b2b774ceb62f13ea27e53a3ea49422` (glibc static-PIE build; the shipped dist artifact is the stripped musl build) |

## Sources and provenance

Package-managed binaries only, installed from the official Kali mirror
(`https://kali.download/kali`), snapshot date 2026-12-18. Ordinary programs
were package-managed; the escape attempts in the prevention table used the
repository's own test payloads. No network access happened inside the
sandbox; the only network use was the one-time package installation outside it.

| Thing | Package / version | Upstream | sha256 (full) |
|---|---|---|---|
| busybox | busybox-static `1:1.38.0-3+b2` | http://www.busybox.net | `7608fb9732b11e9cd0f7cdeaa537ca61a4991907b83b2fdf6fcdcb577f07d932` |
| true | coreutils `9.10-1` | https://gnu.org/software/coreutils | `69745c15f1bbe866f4001a30b64081161a90dc8e669922e921296021ce55ebb3` |
| echo | coreutils `9.10-1` | https://gnu.org/software/coreutils | `75ee12ee3cf1e5381c52d256736c860439b3db989c46a08ca2440b061f779ae4` |
| ls | coreutils `9.10-1` | https://gnu.org/software/coreutils | `69236e4221b44dd6fbf0f3bf15f4ec618078fccb05322e3a9d6f5f790d0a91bb` |
| id | coreutils `9.10-1` | https://gnu.org/software/coreutils | `49c1519603dbe30f4f75cfa41245ec3771867592f2df6d262c560a7f23185e6c` |
| uname | coreutils `9.10-1` | https://gnu.org/software/coreutils | `a71e79b96304295ce77f52bd69020dee11e3423d4a0e24919c7ed0c1fcefb1f8` |
| date | coreutils `9.10-1` | https://gnu.org/software/coreutils | `73354ebed2d83a6c262b259206859fff0e1cb21f5db749e3ac6b256285caca1e` |
| dash (`sh`) | dash `0.5.12-12` | Debian/Kali | `a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7` |
| bubblewrap | bubblewrap `0.11.2-2` | https://github.com/containers/bubblewrap | `042763bc80c8a895a497e6f801af003d585ea5588a580f7a4349d9ab2aa22980` |

A rolling mirror will not reproduce these versions later; a snapshot date
and the hashes above are the reproducibility key.

## Staging (exact commands)

Isolation root `$R=/tmp/zj-real2/root`:

```sh
mkdir -p $R/bin $R/etc $R/data
cp /usr/bin/busybox $R/bin/busybox
printf 'Z-Jail real-program demo root\n' > $R/etc/motd
printf 'hostname-inside-jail\n' > $R/etc/hostname
seq 1 100 > $R/data/numbers.txt
printf 'alpha\nbeta\ngamma\n' > $R/data/text.txt
```

Matrix root `$RR=/tmp/zj-real2/realroot`: each binary staged with the
repository's `scripts/stage-dynamic.sh <binary> $RR` (copies the binary to
`$RR/bin/` plus its ELF interpreter and shared libraries at their host paths),
with `$RR/data/` copied from `$R/data/`.

## Isolation probes (guard mode, one root)

All probes in the single root `$R` above, run as
`z_jail --root=$R -- bin/busybox <cmd>`:

| Probe | exit | Output |
|---|---|---|
| `ls /` | 0 | `bin data etc` |
| `id` | 0 | `uid=65534 gid=65534` |
| `cat /etc/motd` | 0 | `Z-Jail real-program demo root` |
| `cat /proc/self/status` | 1 | `No such file or directory` |
| `cat /tmp/zj-real2/host_only_secret.txt` | 1 | `No such file or directory` (the file exists on the host: `secret-host-marker`) |
| `cat /etc/passwd` | 1 | `No such file or directory` (the host has one) |
| `touch /pwn` / `/data/pwn` / `/bin/pwn` | 1 | `Permission denied` (every top-level directory) |
| `uname -a` | 0 | host kernel string |
| `hostname` | 0 | `Hossam-Ahmed` (UTS namespace exists, hostname unchanged) |

Host filesystem and `/proc` are invisible, the guest is `nobody`, and every
top-level directory refuses writes for that uid. That last point is a DAC
property of the staged root, not a sandbox guarantee: `pivot_into()` does
not remount the root read-only, so an operator-staged directory writable by
the guest uid would let the guest persist files -- and under `--dynamic`
map them executable and run them (observed in review with a 0777 `/data`).
Keep the staged root read-only (see `docs/SECCOMP.md`).

Network, stated precisely: the network namespace has no external interfaces
in every mode, but `socket(2)` itself is only denied when a whitelist
profile is selected. In guard mode the repo's `payload_socket` prints
`socket ok` and exits 0; under `--seccomp-enforce` it is killed.

## Program matrix: 48 package-managed userland programs

Under `--dynamic`, each program run once with simple arguments; per-program
records in `matrix.csv` (`program, argv, z_jail exit, audit filter, verdict,
audit exit, blocking syscall`). The blocking syscall column is from
`strace -f`; the audit record itself names only the filter and the verdict.

**19 ran** (18 with exit 0, plus `tty` which exits 1 because stdin is not a
tty): `true false echo pwd printf seq expr test factor od tac head tail
dirname basename env printenv hostname tty`.

**29 contained** (killed by seccomp, SIGSYS):

| Blocking syscall | Programs |
|---|---|
| `fadvise64` | `base64 md5sum sha1sum cksum nl cut tr tee comm paste fold wc` |
| `statfs` | `mkdir stat find sed` |
| `socket` | `whoami groups` |
| `sched_getscheduler` | `nproc sort` |
| `dup2` / `dup3` | `split` / `shuf uniq` |
| `readlink` | `realpath readlink` |
| `utimensat`, `symlinkat`, `umask`, `mincore` | `touch`, `ln`, `chmod`, `grep` |

`busybox` itself is killed at startup in **both** whitelist profiles by
`prctl(PR_GET_NAME)` (`prctl` is intentionally absent from both whitelists);
in guard mode it runs.

None of these blockers is an attack: they are ordinary libc and startup
calls. A kill is what a correct denial and what an over-broad rule both look
like; the per-program trace is what separates them.

## Prevention records (escape attempts)

Eight escape attempts under each whitelist profile plus two guard-mode rows
-- **20 runs, all `REJECT` with audit `exit_code=-31` (SIGSYS)**:

| Attempt | static profile | dynamic profile |
|---|---|---|
| `socket()` | killed, whitelist-v1 | killed, dynamic-v1 |
| `ptrace()` | killed, whitelist-v1 | killed, dynamic-v1 |
| `chroot()` | killed, whitelist-v1 | killed, dynamic-v1 |
| `mount()` | killed, whitelist-v1 | killed, dynamic-v1 |
| `mmap PROT_EXEC` (anon) | killed, whitelist-v1 | killed, dynamic-v1 |
| `mprotect -> EXEC` | killed, whitelist-v1 | killed, dynamic-v1 |
| double chroot | killed, whitelist-v1 | killed, dynamic-v1 |
| self-modifying mmap | killed, whitelist-v1 | killed, dynamic-v1 |
| `prctl(PDEATHSIG,0)` (guard mode) | -- | -- (guard-v1) |
| x32 `prctl(PDEATHSIG)` (guard mode) | -- | -- (guard-v1) |

The audit records of these runs are committed in `audit_records/`, and the
chain verifies with the verifier documented in `docs/AUDIT_SCHEMA.md`.
Deny-by-default applies when a whitelist profile is selected; with no
seccomp flag the guard allows everything except `PR_SET_PDEATHSIG`
(namespaces and the capability drop still contain the guest).

## Performance

### Uniform workload

Same freestanding static binary (`exit_group(0)`, no libc) in the same root
for every tool; 5 warm-ups + 50 samples; wait4 harness (`CLOCK_MONOTONIC`
wall time, `ru_maxrss`). Quiet-host session (load average 1.7-2.2 during the
run), 2026-12-18:

| Row | mean +/- sd (ms) | 95% CI (ms) | median | p95 | max | RSS mean / max (MiB) |
|---|---|---|---|---|---|---|
| bare workload | 0.45 +/- 0.11 | [0.42, 0.48] | 0.44 | 0.64 | 0.88 | 0.74 / 0.74 |
| bwrap | 5.29 +/- 0.93 | [5.03, 5.55] | 5.24 | 7.20 | 7.25 | 2.10 / 2.25 |
| z_jail guard | 5.41 +/- 0.64 | [5.23, 5.59] | 5.27 | 6.59 | 6.85 | 0.75 / 0.79 |
| z_jail static | 5.29 +/- 0.48 | [5.15, 5.42] | 5.27 | 6.01 | 6.33 | 0.75 / 0.81 |
| z_jail dynamic | 5.54 +/- 0.77 | [5.32, 5.75] | 5.45 | 7.32 | 8.30 | 0.78 / 0.80 |
| z_jail static, no audit | 3.24 +/- 0.49 | [3.10, 3.37] | 3.13 | 4.01 | 5.48 | 0.77 / 0.80 |
| z_jail guard, no audit | 3.31 +/- 0.74 | [3.10, 3.51] | 3.18 | 5.08 | 5.96 | 0.75 / 0.80 |

What the numbers support on this host:

- The audit write plus `fdatasync` costs about 2 ms of the ~5.3 ms setup
  (5.29 -> 3.24 with `--no-audit`).
- The seccomp whitelist itself is within noise of the guard
  (5.29 / 5.41 / 5.54, overlapping CIs).
- z_jail is in bwrap's latency class (~5.3-5.5 ms) while it also does
  `pivot_root`, a capability drop, seccomp and an audit record, and its
  resident set is about a third of bwrap's (0.75 vs 2.10 MiB mean).

The CI column uses the normal quantile (1.96); with n=50 the t quantile is
2.0096, a small widening. Earlier sessions measured while an unrelated
`pytest` from another project held ~14 CPUs (load ~19) are kept in
`bench_uniform_loaded.csv` and are not usable for comparison.

### Mixed real programs (not like-for-like)

Recomputed from the committed CSVs; each row is a different program, profile
and feature set, so rows must not be compared with each other:

| Command | mean (ms) | median | p95 | max | RSS mean (MiB) |
|---|---|---|---|---|---|
| z_jail + `uname` (dynamic) | 6.16 | 6.10 | 7.09 | 7.52 | 1.55 |
| z_jail + `echo` (dynamic) | 7.77 | 7.00 | 11.34 | 30.07 | 1.52 |
| z_jail + `ls` (no seccomp) | 10.85 | 9.84 | 18.12 | 22.25 | 2.06 |
| bwrap + `echo` | 5.87 | 5.90 | 6.90 | 7.39 | 2.12 |
| bare `echo` | 1.20 | 1.20 | 1.43 | 1.67 | 1.86 |

The drvfs penalty is z_jail-specific, not a general WSL2 property: invoking
the same z_jail binary from `/mnt/d` measured 16.9-18.2 ms, while drvfs bare
`echo` (1.09 ms) and bwrap (4.96 ms) were not slower. Audit `fdatasync` on
drvfs is the plausible mechanism; a placement factorial would settle it.
On drvfs the audit file also reports `"append_only": false` (`chattr +a` is
unavailable there), so drvfs runs are also weaker audit evidence.

## Interpretation

- The sandbox is deny-by-default and fails closed: a non-whitelisted call
  is killed and audited. That is containment, but it is not proof that
  every killed program was dangerous -- most traced causes are ordinary
  libc/startup calls. The accurate summary of this data: no escape was
  observed in the tested set, the whitelist refuses the majority of
  ordinary programs, and compatibility is the cost.
- The audit record is a receipt (`verdict`, `exit_code`, filter), not a
  diagnosis; the syscall that caused a kill is only visible with `strace`.
- Isolation of the host filesystem, `/proc`, identity and capabilities held
  in every probe; the UTS hostname leaks; the read-only root is staging DAC,
  not an enforced sandbox property; `socket(2)` is denied only by the
  whitelist profiles.

## Limits

- Single WSL2 kernel and host; numbers are relative, not absolute.
- Latency measured under heavy unrelated host load (see the caveat).
- The 48-program matrix ran under `--dynamic` only.
- The x32 row depends on `CONFIG_X86_X32_ABI` (present here); the test
  accepts exit 44 on kernels without it.

## Raw data in this directory

- `matrix.csv` -- per-program record for the 48-program matrix
- `prevention.csv` -- the 20 escape-attempt runs with filter/verdict/exit
- `isolation.txt` -- the isolation probes as captured
- `bench_uniform.csv` -- the uniform-workload stats
- `csv/` -- per-sample latency CSVs
- `audit_records/` -- the audit files of the prevention runs
