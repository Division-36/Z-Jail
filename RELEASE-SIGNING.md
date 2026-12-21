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
