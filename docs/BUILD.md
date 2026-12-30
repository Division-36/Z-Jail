# Build

## Requirements

- GCC 11+ (tested on 11, 13.3, 15.2)
- Linux kernel >= 5.4 (namespaces, seccomp-BPF, pivot_root)
- No external libraries — just the standard C toolchain

## Targets

```
make              # build z_jail (static-PIE by default; dist ships it stripped)
make clean        # remove build artifacts
make check        # smoke test (runs --version)
make test         # run full test suite (98 scenarios, needs root)
make install      # install to $DESTDIR/usr/local/bin + man page
make uninstall    # remove installed files
make dist         # create release tarball in _dist/
make build_id     # print the build ID string
make help         # show all targets
make valgrind-check  # run under Valgrind (leak check)
make pre-commit-check  # check for tab indentation issues
```

## Compile-time Options

```sh
make STATIC=0              # PIE (ASLR-hardened) build instead of static
make STATIC=musl           # musl static-PIE (dist build; needs musl-tools)
make CC=clang              # use a different compiler
make CFLAGS="-O3 -march=native"  # custom flags
```

## Test

```sh
make -C tests setup          # build test payloads and root filesystems
sudo bash tests/run_tests.sh  # 98 scenarios (needs root for namespaces)
```

Or simply:

```sh
make test   # does both setup and run_tests.sh
```

## Packages

Prebuilt channels (Linux x86_64): the signed apt repository (see below),
GitHub release tarballs, RubyGems (`gem install zjail`), GitHub Container
Registry (`ghcr.io/division-36/z-jail`), the Homebrew tap
(`brew tap division-36/tap && brew install zjail`) and the Nix flake
(`nix run github:Division-36/Z-Jail`).

In-tree builders:

```sh
make packages                 # Python wheel + Ruby gem (musl binary staged in)
packaging/debian/make_deb.sh   # Debian/Ubuntu .deb
make dist                     # release tarball (binary, man page, completions)
```

The Python wheel uploads with `twine`, the gem with `gem push`. The signed
apt repository lives under `apt/` on the Pages site and is built by
`packaging/apt/make_repo.sh` from the .deb.
