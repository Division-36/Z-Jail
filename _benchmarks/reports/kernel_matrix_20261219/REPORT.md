# Kernel matrix: Ubuntu 22.04 (kernel 5.15)

Date: 2026-12-19. z_jail commit after this run's fixes: the fix commit
`fix(seccomp): allow the glibc startup calls the 5.15 kernel needs`.

## How

Multipass on this machine cannot fetch images (its downloader produces a
corrupt file on every attempt -- hash mismatch with a different hash each
time -- while curl downloads the identical image byte-perfect), so the
matrix runs on **QEMU 11.1.3 (TCG, no KVM in WSL2)** inside WSL2, booting the
official Ubuntu cloud image:

- Image: `ubuntu-22.04-server-cloudimg-amd64.img`, jammy release-20261213,
  from `https://cloud-images.ubuntu.com/releases/22.04/release-20261213/`,
  sha256 `3b788f8261b332ecda073aae2d3eed458b54a824479c045a4902bc4861932143`,
  704,048,128 bytes (qcow2), virtual size 2.2 GiB.
- Boot: qcow2 overlay over the verified image (the original is never
  modified), 2 vCPU, 2 GiB RAM, virtio disk, cloud-init NoCloud seed,
  serial console captured to a log.
- The seed installs the build toolchain from the Ubuntu archive, extracts a
  snapshot of this repository, builds, runs the full scenario suite as
  root, prints `uname -r`, and powers off.
- Kernel: `5.15.0-208-generic` (GA kernel of the image).
- Because the VM's root is ext4, the append-only (`chattr +a`) audit path is
  exercised for real here, unlike the drvfs checkout.

Under TCG the whole cycle takes roughly 20-40 minutes; each number below is
one run.

## Result

Final run: **98 passed, 0 failed, 0 skipped** (`SUITE-EXIT=0`).

## What the matrix found (and fixed)

| Step | Run | Result |
|---|---|---|
| Baseline (HEAD `bc70a35`) | 1 | 67/98; all 31 failures were SIGSYS kills of the guest at static glibc startup |
| `uname` added to the static profile | 2 | still 67/98 -- one strace-diff run then listed every remaining gap at once |
| Complete gap analysis (raw syscall numbers of the payloads vs the whitelist) | -- | static profile missing `readlink(89)`, `newfstatat(262)`, terminal `ioctl(16)` on 5.15; dynamic profile missing `readlink(89)` |
| `readlink`, `newfstatat`, `ioctl(TCGETS/TCGETS2)` added to the static profile | 3 | 94/98; the 4 remaining failures were dynamic-profile scenarios (`mmap file PROT_EXEC`, dynamic exec chain, uid/gid, hello_static under `--dynamic`) |
| `readlink` added to the dynamic profile | 4 | **98/98** |

Root cause: glibc's C-runtime startup on kernel 5.15 uses syscalls that the
newer glibc on the 6.18 development host does not. They are read-only
calls (`uname`, `readlink`, `newfstatat`, terminal queries), and all of
them were already allowed in the dynamic profile except `readlink`.

Profile sizes after the fix (emitter test pins them):

- static: 30 entries, 6 arg rules, 109 instructions, max jump 106
- dynamic: 43 entries, 12 arg rules, 166 instructions, max jump 163

Both are well below the classic-BPF 255 jump limit.

## Limits

- TCG emulation: timing inside the VM is meaningless; this run is a
  correctness matrix, not a benchmark.
- One run per configuration; the final run is the reported one.
- The guest sees the hostname of the WSL host through the UTS namespace
  (documented elsewhere).

## Pending

Ubuntu 24.04 (kernel 6.8) and 26.04 (kernel 7.0) runs will be appended here
as separate reports once their images are fetched and verified.
