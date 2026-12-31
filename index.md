---
title: Z-Jail
---

# Z-Jail

A lightweight, multi-layer Linux sandbox for untrusted native code: namespaces, `pivot_root`, `NO_NEW_PRIVS`, capability dropping, a seccomp-BPF whitelist and a BLAKE2b-256 hash-chained audit trail. Zero external dependencies, static-PIE musl binary (~111 KiB stripped).

## Verified across Ubuntu LTS kernels

**98/98 test scenarios** from a clean in-guest build on Ubuntu **22.04 (kernel 5.15)**, **24.04 (6.8)** and **26.04 (7.0)**.

## Quick start

```sh
git clone https://github.com/Division-36/Z-Jail.git
cd Z-Jail
make
sudo ./z_jail --root=/path/to/rootfs --seccomp-enforce -- /bin/ls
```

Or install the signed release tarball (no toolchain needed):

```sh
tar xzf z-jail-1.2.0.tar.gz
sudo install -m 755 z_jail /usr/local/bin/
sudo install -m 644 man/z_jail.1 /usr/local/share/man/man1/
```

## Packages

| Channel | Install |
|---|---|
| apt (Debian/Ubuntu) | signed repository, see below |
| RubyGems | `gem install zjail` |
| Homebrew tap | `brew tap division-36/tap && brew install zjail` |
| Nix | `nix run github:Division-36/Z-Jail` |
| Container | `docker run --rm ghcr.io/division-36/z-jail:1.2.0 --version` |

### apt repository

Signed by GPG key `EE312DB36D291264CFA633D88425CD491504A21A` (expires 2028-12-22):

```sh
curl -fsSL https://division-36.github.io/Z-Jail/apt/z-jail-archive-keyring.asc \
  | sudo tee /usr/share/keyrings/z-jail-archive-keyring.asc >/dev/null
echo "deb [signed-by=/usr/share/keyrings/z-jail-archive-keyring.asc] https://division-36.github.io/Z-Jail/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/z-jail.list
sudo apt update && sudo apt install zjail
```
| Debian/Ubuntu (apt) | signed repository at `division-36.github.io/Z-Jail/apt` |

## Documentation

- [README](https://github.com/Division-36/Z-Jail#readme)
- [Architecture](https://github.com/Division-36/Z-Jail/blob/main/docs/ARCHITECTURE.md)
- [Sandbox layers](https://github.com/Division-36/Z-Jail/blob/main/docs/SANDBOX.md)
- [seccomp-BPF profile](https://github.com/Division-36/Z-Jail/blob/main/docs/SECCOMP.md)
- [Audit schema](https://github.com/Division-36/Z-Jail/blob/main/docs/AUDIT_SCHEMA.md)
- [Threat model](https://github.com/Division-36/Z-Jail/blob/main/docs/THREAT_MODEL.md)
- [Benchmarks](https://github.com/Division-36/Z-Jail/blob/main/docs/BENCHMARKS.md)
- [Build](https://github.com/Division-36/Z-Jail/blob/main/docs/BUILD.md)

## Research

- Z. Salah, A. Y. Abdelkafy, M. A. Shaaban, A. A. Mohamed,
  "Z-Jail: A Lightweight Multi-Layer Sandbox for Auditable Native Code
  Execution on Linux", IEEE NILES 2026 (8th Novel Intelligent and Leading
  Emerging Sciences Conference), Nile University, Giza, Egypt, October 2026.

## Releases

- [v1.2.0](https://github.com/Division-36/Z-Jail/releases/tag/v1.2.0) (current) &mdash; [changelog](https://github.com/Division-36/Z-Jail/blob/main/CHANGELOG.md)
- [All releases](https://github.com/Division-36/Z-Jail/releases)

Artifacts are signed with minisign; the public key and verification steps are in [RELEASE-SIGNING.md](https://github.com/Division-36/Z-Jail/blob/main/RELEASE-SIGNING.md).

## Security

Report vulnerabilities per [SECURITY.md](https://github.com/Division-36/Z-Jail/blob/main/SECURITY.md). Licensed under [MIT](https://github.com/Division-36/Z-Jail/blob/main/LICENSE).
