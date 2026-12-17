# Z-Jail WSL2 Benchmark Run — 2026-12-17

Commit: 619b3a6 (code measured; docs commit follows)
Kernel: 6.18.58.1-microsoft-standard-WSL2 (WSL2, Kali)
Methodology: freestanding exit_group(0) workload (no libc), wait4 harness
(CLOCK_MONOTONIC wall + ru_maxrss), 5 warm-ups + 50 samples per tool,
audit enabled (default) for z_jail. Binary, sandbox root, and audit
directory under WSL-native /tmp unless named drvfs.

| Mode | Latency mean +/- sd (ms) | 95% CI (ms) | Peak RSS mean (MiB) | Raw |
|------|--------------------------|-------------|---------------------|-----|
| z_jail (seccomp enforced, /tmp) | 4.85 +/- 0.36 | [4.75, 4.95] | 0.84 | z_jail.csv |
| z_jail (no seccomp, PDEATHSIG guard, /tmp) | 5.04 +/- 0.76 | [4.83, 5.25] | 0.76 | z_jail_noseccomp.csv |
| bwrap (no default seccomp) | 3.22 +/- 0.78 | [3.00, 3.43] | 2.12 | bwrap.csv |
| z_jail (seccomp, binary+audit on drvfs) | 14.76 +/- 0.52 | [14.62, 14.91] | 0.63 | z_jail_drvfs.csv |

All runs exited 0 (50/50 per tool). nsjail: no package in this distro's
repositories (apt: Unable to locate package nsjail); not measured.
