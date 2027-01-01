# Security Policy

## Reporting

Report vulnerabilities to **zs.01117875692@gmail.com**.

PGP/GPG fingerprint: `EE312DB36D291264CFA633D88425CD491504A21A` (expires 2028-12-22; the same key signs the apt repository). Release tarballs are signed with a separate minisign key; see `RELEASE-SIGNING.md` for both.

## Scope

Z-Jail makes no security guarantees. It is a defence-in-depth sandbox, not a formally verified security boundary. Use at your own risk.

## Acknowledgments

- **Yang Wang (ISCAS)** `<wangyang25@otcaix.iscas.ac.cn>` — privately reported the OCI `SCMP_CMP_EQ` / 32-bit `OP_EQ` round-trip downgrade in `seccomp-profile-generator`, and contributed the fix and regression tests (issue #3, PR #4).
