# Real-program isolation and performance run

Date: 2026-12-18. z_jail commit `8d82300`, built locally (glibc static-PIE).
Host: WSL2 Kali, kernel `6.18.58.1-microsoft-standard-WSL2`, glibc `2.43-7`,
Intel-class x86_64 laptop.

Only well-known, package-managed programs were executed. Nothing was
downloaded except `busybox-static` from the official Kali mirror
(`kali.download`); no network tool was ever run inside or outside the jail.

## Sources and provenance

| Thing | Version (Kali/Debian package) | Upstream | sha256 |
|---|---|---|---|
| busybox-static | `1:1.38.0-3+b2` | http://www.busybox.net | `7608fb9732b11e9cd0f7cdeaa537ca61a4991907b83b2fdf6fcdcb577f07d932` |
| coreutils | `9.10-1` | https://gnu.org/software/coreutils | `echo 75ee12ee…f779ae4`, `ls 69236e42…d0a91bb`, `id 49c15196…3185e6c`, `uname a71e79b9…cefb1f8`, `date 73354ebe…85caca1e` |
| dash (`sh`) | `0.5.12-12` | Debian/Kali | — |
| bubblewrap | `0.11.2-2` | https://github.com/containers/bubblewrap | — |
| glibc | `2.43-7` | — | — |
| z_jail | local repo `8d82300` | — | — |

## Isolation observed from inside (busybox guest, no seccomp)

| Probe | Result |
|---|---|
| `id` | `uid=65534 gid=65534` (not root) |
| `ls /` | only the staged jail root (`bin data`) |
| staged file `cat /etc/motd` | readable |
| `cat /proc/self/status` | `No such file or directory` -- host proc not mounted in the jail |
| host-only file | `No such file or directory` -- host filesystem invisible |
| `touch /pwn` | `Permission denied` -- rootfs not writable by the guest |
| `uname -a` | host kernel string and hostname `Hossam-Ahmed` (UTS namespace exists but the hostname is not changed) |

## Wide matrix: 48 real coreutils programs under `--dynamic`

All staged from `/usr/bin` with `scripts/stage-dynamic.sh`. **20 ran,
28 were contained** (killed by the seccomp whitelist).

Ran: `true false echo pwd printf seq expr test factor od tac head tail
dirname basename env printenv hostname tty`.

Contained (killed): `base64 md5sum sha1sum cksum nl cut tr realpath
readlink whoami groups nproc mkdir touch ln chmod stat find tee comm paste
split shuf fold sort uniq wc grep sed`.

Known blocking syscalls (from strace, earlier run):
`cat/wc/sort/sha256sum` -> `fcntl(F_GETFL)` on stdout; `ls/id` ->
`statfs("/sys/fs/selinux")` (libselinux init); `sleep` ->
`clock_nanosleep`; `sh` -> `getppid`. Other contained programs were not
individually traced.

busybox itself is killed in **both** profiles at startup by
`prctl(PR_GET_NAME)` -- `prctl` is intentionally absent from both
whitelists.

## Prevention records (escape attempts): each blocked and audited

| Attempt | run exit | audit verdict | exit_code | filter |
|---|---|---|---|---|
| `socket()` | 1 | REJECT | -31 | whitelist-v1 |
| `ptrace()` | 1 | REJECT | -31 | whitelist-v1 |
| `chroot()` | 1 | REJECT | -31 | whitelist-v1 |
| `mount()` | 1 | REJECT | -31 | whitelist-v1 |
| `mmap PROT_EXEC` | 1 | REJECT | -31 | whitelist-v1 |
| `mprotect -> EXEC` | 1 | REJECT | -31 | whitelist-v1 |
| double chroot | 1 | REJECT | -31 | whitelist-v1 |
| self-modifying mmap | 1 | REJECT | -31 | whitelist-v1 |
| `prctl(PDEATHSIG,0)` (guard mode) | 1 | REJECT | -31 | guard-v1 |
| x32 `prctl(PDEATHSIG)` (guard mode) | 1 | REJECT | -31 | guard-v1 |

`-31` is SIGSYS: the seccomp filter killed the caller and the audit record
was still written. Containment is the product working as designed
(deny-by-default), and the record is the report.

## Latency and memory (50 samples + 5 warm-ups, wait4 harness)

z_jail binary, guest root and audit directory under `/tmp` (WSL-native
filesystem) for a fair comparison.

| Command | Latency mean +/- sd (ms) | 95% CI (ms) | Peak RSS (MiB) |
|---|---|---|---|
| z_jail + uname (dynamic) | 6.16 +/- 0.58 | [5.99, 6.32] | 1.55 |
| z_jail + echo (dynamic) | 7.77 +/- 3.67 | [6.75, 8.79] | 1.52 |
| z_jail + ls (no seccomp) | 10.85 +/- 3.32 | [9.93, 11.77] | 2.06 |
| bwrap + echo | 5.87 +/- 0.61 | [5.70, 6.04] | 2.12 |
| bare echo (no sandbox) | 1.20 +/- 0.13 | [1.17, 1.24] | 1.86 |

Invoking the same z_jail binary from the drvfs checkout (`/mnt/d`) instead
of `/tmp` measured ~17 ms: filesystem placement dominates under WSL2.
Raw per-sample CSVs: `csv/`.

## Interpretation

- Isolation held for every program: uid 65534, no host /proc, no host
  files, read-only root, no network syscalls available.
- The seccomp whitelist is deny-by-default: 28 of 48 ordinary programs and
  all 10 escape attempts were killed with an audit record. This is the
  sandbox succeeding at containment, not a benchmark failure.
- The cost of that policy is compatibility: real programs need syscalls
  (`fcntl`, `statfs`, `getppid`, `clock_nanosleep`) the whitelist does not
  allow. Widening it is a security decision, not a bug fix.

## Limits

- Single WSL2 kernel; numbers are relative, not absolute (high sd on two
  rows shows host noise).
- Containment reasons are straced for a subset only; the rest are marked
  contained without an individual trace.
- The UTS namespace is created but the hostname is unchanged.
