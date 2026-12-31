# Release Signing

v1 release artifacts are signed with [minisign](https://jedisct1.github.io/minisign/).

## Public Key

```
RWS5hsqUATFws1WhtaDALEj0xSp7P1QfYvdmTCVkk3SdvinUnpplKzQL
```

The 1.2.0 key (id `B3703101…`) replaced the earlier published key
(id `A62D7586…`) on 2026-12-21; the old key never signed a published
artifact.

## Verification

```sh
minisign -Vm z-jail-<VERSION>.tar.gz -P "RWS5hsqUATFws1WhtaDALEj0xSp7P1QfYvdmTCVkk3SdvinUnpplKzQL"
```

## Signing Process

1. Build `make dist`
2. Sign: `minisign -Sm _dist/z-jail-<VERSION>.tar.gz`
3. Upload: `_dist/z-jail-<VERSION>.tar.gz`, `_dist/z-jail-<VERSION>.tar.gz.minisig`

## apt Repository Key (GPG)

The signed apt repository (`https://division-36.github.io/Z-Jail/apt`) uses a
separate GPG key:

- Fingerprint: `EE312DB36D291264CFA633D88425CD491504A21A`
- UID: `Ziad Salah <zs.01117875692@gmail.com>`
- Created 2026-12-23, expires **2028-12-22**
- Public key published at `apt/z-jail-archive-keyring.asc` (and in the apt
  tree); verify the fingerprint out of band before trusting a fetched key.

The apt `Release` file is signed with this key (`gpg --clearsign` for
`InRelease`, detached ASCII armor for `Release.gpg`). On expiry, rotate the
key, re-sign the repository, and update the fingerprint in `README.md`,
`SECURITY.md` and this file.
