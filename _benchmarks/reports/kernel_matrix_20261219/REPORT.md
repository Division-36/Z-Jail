# Kernel matrix: Ubuntu LTS cloud images

z_jail source for every run below: `git archive HEAD` of `3781647`
(which includes the seccomp profile fixes from `a71bb28`,
`fix(seccomp): allow the glibc startup calls the 5.15 kernel needs`).
The export contains tracked sources only -- no prebuilt objects, binaries, or
test payloads -- so each guest builds `z_jail` and the test payloads with its
own compiler and C library. An earlier pass used a tar of the working tree
instead; the guests reused host-built objects and test payloads, so those
results were discarded and every configuration was re-run from the clean
export.

## Method

Multipass on this machine cannot fetch images (its downloader produces a
corrupt file on every attempt -- hash mismatch with a different hash each
time -- while curl downloads the identical image byte-perfect), so the
matrix runs on **QEMU 11.1.3 (TCG, no KVM in WSL2)** inside WSL2, booting the
official Ubuntu cloud image:

- Boot: qcow2 overlay over the verified image (the original is never
  modified), 2 vCPU, 2 GiB RAM, virtio disk, cloud-init NoCloud seed,
  serial console captured to a log.
- The seed installs the build toolchain from the Ubuntu archive, extracts the
  source export, builds `z_jail` and the test payloads in the guest, runs the
  full 98-scenario suite as root, prints `uname -r`, and powers off.
- Because the VM's root is ext4, the append-only (`chattr +a`) audit path is
  exercised for real here, unlike the drvfs checkout.

Under TCG the whole cycle takes roughly 20-40 minutes; each number below is
one run.

## Ubuntu 22.04 (kernel 5.15)

Image: `ubuntu-22.04-server-cloudimg-amd64.img`, jammy release-20261213,
from `https://cloud-images.ubuntu.com/releases/22.04/release-20261213/`,
sha256 `3b788f8261b332ecda073aae2d3eed458b54a824479c045a4902bc4861932143`,
704,048,128 bytes (qcow2), virtual size 2.2 GiB.

Kernel: `5.15.0-208-generic` (GA kernel of the image).

Result: **98 passed, 0 failed, 0 skipped** (`SUITE-EXIT=0`). The clean-export
run (2026-12-21) built `z_jail` (gcc 11, glibc 2.35, static-pie, 1,274,312
bytes) and every test payload inside the guest before the suite.

### What the 5.15 pass found (and fixed)

| Step | Run | Result |
|---|---|---|
| Baseline (HEAD `bc70a35`) | 1 | 67/98; all 31 failures were SIGSYS kills of the guest at static glibc startup |
| `uname` added to the static profile | 2 | still 67/98 -- one strace-diff run then listed every remaining gap at once |
| Complete gap analysis (raw syscall numbers of the payloads vs the whitelist) | -- | static profile missing `readlink(89)`, `newfstatat(262)`, terminal `ioctl(16)` on 5.15; dynamic profile missing `readlink(89)` |
| `readlink`, `newfstatat`, `ioctl(TCGETS/TCGETS2)` added to the static profile | 3 | 94/98; the 4 remaining failures were dynamic-profile scenarios (`mmap file PROT_EXEC`, dynamic exec chain, uid/gid, hello_static under `--dynamic`) |
| `readlink` added to the dynamic profile | 4 | **98/98** |

Root cause: the 5.15 guest's static glibc startup makes read-only calls
(`uname`, `readlink`, `newfstatat`, terminal `ioctl` queries) that the static
profile did not allow; all of them were already allowed in the dynamic
profile except `readlink`. The test binaries built in the guest died with
SIGSYS before `main`, and a strace diff inside the VM listed the missing
numbers.

Profile sizes after the fix (emitter test pins them):

- static: 30 entries, 6 arg rules, 109 instructions, max jump 106
- dynamic: 43 entries, 12 arg rules, 166 instructions, max jump 163

Both are well below the classic-BPF 255 jump limit.

## Ubuntu 24.04 (kernel 6.8)

Image: `ubuntu-24.04-server-cloudimg-amd64.img`, noble release-20261213,
from `https://cloud-images.ubuntu.com/releases/24.04/release-20261213/`,
sha256 `ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2`,
607,870,464 bytes (qcow2), virtual size 3.5 GiB.

Kernel: `6.8.0-155-generic` (GA kernel of the image).

Result: **98 passed, 0 failed, 0 skipped** (`SUITE-EXIT=0`). The clean-export
run (2026-12-21) built `z_jail` (gcc 13.3.0, glibc 2.39, static-pie,
1,196,848 bytes) and every test payload inside the guest before the suite.
No further profile changes were needed beyond the 5.15 fixes in `a71bb28`.

## Ubuntu 26.04 (kernel 7.0)

Image: `ubuntu-26.04-server-cloudimg-amd64.img`, resolute release-20261212,
from `https://cloud-images.ubuntu.com/releases/26.04/release-20261212/`
(the URL redirects to `/releases/resolute/`), sha256
`3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0`,
846,237,696 bytes (qcow2), virtual size 3.5 GiB.

Kernel: `7.0.0-48-generic` (GA kernel of the image).

Result: **98 passed, 0 failed, 0 skipped** (`SUITE-EXIT=0`). The clean-export
run (2026-12-21) built `z_jail` (gcc 15.2.0, glibc 2.43, static-pie,
1,254,144 bytes) and every test payload inside the guest before the suite.
No profile changes were needed for 7.0 beyond the 5.15 fixes in `a71bb28`.

## Summary

| Release | Kernel | Toolchain in guest | z_jail size | Result |
|---|---|---|---|---|
| 22.04 | 5.15.0-208-generic | gcc 11, glibc 2.35 | 1,274,312 B | 98/98 |
| 24.04 | 6.8.0-155-generic | gcc 13.3.0, glibc 2.39 | 1,196,848 B | 98/98 |
| 26.04 | 7.0.0-48-generic | gcc 15.2.0, glibc 2.43 | 1,254,144 B | 98/98 |

Every run built `z_jail` and all test payloads inside its guest from the same
clean source export.

## Limits

- TCG emulation: timing inside the VM is meaningless; these runs are a
  correctness matrix, not a benchmark.
- One run per configuration; the reported run is the final one.
- The guest sees the hostname of the WSL host through the UTS namespace
  (documented elsewhere).
