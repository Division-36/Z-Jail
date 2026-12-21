# Benchmarks

Reports stored in `_benchmarks/reports/`.

A real-program isolation run (ordinary programs, escape attempts and
host-load caveats; mixed workloads, not the uniform methodology below) is in
[`_benchmarks/reports/real_programs_20261218/REPORT.md`](../_benchmarks/reports/real_programs_20261218/REPORT.md).

## Metrics
- **Latency**: wall-clock time for one sandbox invocation (fork -> full
  isolation setup -> `execve` -> child exit -> reap), measured with a
  `getrusage`-based harness using `CLOCK_MONOTONIC`.
- **Memory**: peak resident set (`ru_maxrss` from `wait4`) of the launcher
  process for one invocation.

## Methodology (current)

- Host: Ubuntu 26.04 LTS, kernel `7.0.0-27-generic`, Intel i7-11800H (4 vCPUs), 3.8 GiB RAM (raw data in `_benchmarks/vm_results/`). A current WSL2 run on the same hardware (`_benchmarks/reports/wsl_run_20261217/`) measures `z_jail` at 4.85 ms vs 2.31 ms natively (~2.1x) due to virtualization overhead.
- Uniform workload for every tool: a freestanding, statically linked
  binary whose entire body is `exit_group(0)` (no libc startup), so the
  process passes the `seccomp whitelist` policy and exits cleanly under
  all sandboxes. This isolates *setup* cost from workload cost.
- 50 measured samples per tool after 5 warm-up runs; all runs returned
  exit code 0.
- The mount-propagation bug found during benchmarking (see Notes) has been
  fixed in `src/sandbox.c`, so `z_jail` is measured directly with no
  workaround.

## Native-host numbers

Reference run on native Ubuntu 26.04 LTS, kernel 7.0.0-27-generic
(`_benchmarks/vm_results/`). A current WSL2 run is reported below.

| Tool    | Latency mean +/- sd | 95% CI (ms)   | Peak RSS | Default seccomp |
|---------|---------------------|---------------|----------|-----------------|
| **z_jail** | 2.31 +/- 0.56 ms | [2.16, 2.47] | **1.61 MiB** | yes |
| bwrap   | 3.35 +/- 0.60 ms | [3.18, 3.52] | 2.32 MiB | no |
| nsjail  | 6.28 +/- 1.48 ms    | [5.87, 6.69]  | 7.86 MiB | yes |

In the native run, z_jail has the smallest resident set and the lowest
latency of the three process-level sandboxes. bwrap applies no seccomp by
default and is slightly slower here; z_jail installs a seccomp whitelist,
drops capabilities, and
does `pivot_root` on every run (the `MS_REC|MS_PRIVATE` remount from the
bug fix also walks the mount table, adding a small amount of setup latency).

Binary size (measured 2026-12-21): musl static-PIE dist build
**113,816 B** stripped (the v1.2.0 release artifact; a local build is
216,920 B unstripped, text 92,166 B); glibc static-PIE build 986,520 B
stripped. Source lines of code (`src` + `include`, non-blank): 1,834.

### Current WSL2 run (2026-12-17, commit `619b3a6`)

Same uniform methodology (freestanding `exit_group(0)` workload, 5 warm-ups,
50 samples, `CLOCK_MONOTONIC` + `ru_maxrss` via the wait4 harness) on WSL2,
kernel `6.18.58.1-microsoft-standard-WSL2`, with the binary, sandbox root,
and audit directory under the WSL-native `/tmp` filesystem. Raw per-sample
CSVs are in `_benchmarks/reports/wsl_run_20261217/`.

| Mode | Latency mean +/- sd | 95% CI (ms) | Peak RSS (mean) |
|------|---------------------|-------------|-----------------|
| z_jail (seccomp enforced) | 4.85 +/- 0.36 ms | [4.75, 4.95] | 0.84 MiB |
| z_jail (no seccomp, PDEATHSIG guard) | 5.04 +/- 0.76 ms | [4.83, 5.25] | 0.76 MiB |
| bwrap (no default seccomp) | 3.22 +/- 0.78 ms | [3.00, 3.43] | 2.12 MiB |

nsjail has no package in this distro's repositories and was not measured
in this run. The no-seccomp guard mode is within noise of the seccomp
mode (overlapping confidence intervals). Invoking the same binary from a
drvfs checkout (`/mnt/d/...`) measured 14.76 +/- 0.52 ms: filesystem
placement, not sandbox setup, dominates under WSL2 virtualization.

### Not directly comparable in this environment

- **gVisor (`runsc`)**: the released `runsc` binary segfaults on the WSL2
  kernel used here, so it could not be measured.
- **Firecracker**: isolates via a microVM and boots a guest kernel, so its
  startup is a VM cold-boot (published figure ~125 ms, <5 MiB overhead),
  not a fork/exec setup cost. It is intentionally excluded from the
  fork-to-exec latency table above to avoid an apples-to-oranges
  comparison.

## Notes & caveats

- Numbers are single-host and will differ across kernels, hardware, and
  virtualization (native vs WSL2); treat them as relative, not absolute.
- Overhead figures predate the prlimit64 high-word fix (two extra BPF
  instructions on one rule path; effect negligible).
- WSL2 runs: the current run is above (2026-12-17); an earlier run
  (2026-07-12, `_benchmarks/reports/wsl_run/`) measured z_jail
  5.42 +/- 1.43 ms, bwrap 6.84 +/- 1.91 ms, nsjail 10.18 +/- 2.59 ms with
  z_jail peak RSS 1.55 MiB. Virtualization overhead, not the seccomp
  filter, drives the higher latency relative to the native run.
- Earlier reports in `_benchmarks/reports/` (mean latency ~72 ms, binary
  named `axiom_jail`) were taken with a different harness and do not
  reflect the current binary; re-measuring this codebase with the uniform
  harness above gives the numbers in the table above.
- Mount-propagation fix: `pivot_into()` in `src/sandbox.c` previously
  performed a recursive bind mount without first remarking `/` as
  `MS_PRIVATE`. On systemd hosts where `/` is `MS_SHARED`, repeated
  invocations leaked mounts into the host namespace (and could wedge the
  host). This is now fixed by issuing
  `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)` before the bind
  mount; the recursive remount adds a small amount of setup latency.
