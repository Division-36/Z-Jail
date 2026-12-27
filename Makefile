CC := gcc
CFLAGS ?= -O2 -g
# The flags the build always needs are kept apart from CFLAGS, so that a
# `make CFLAGS=...` (documented in README and docs/BUILD.md) only replaces
# the optimization/debug flags instead of dropping the include path.
ZJ_CFLAGS := -fstack-protector-strong -D_FORTIFY_SOURCE=2
ZJ_CFLAGS += -fPIC -fno-strict-aliasing -Werror=implicit-function-declaration
ZJ_CFLAGS += -Wall -Wextra -std=gnu11 -I include
ZJAIL_VERSION := $(shell cat VERSION)
ZJ_CFLAGS += -DZJAIL_VERSION='"$(ZJAIL_VERSION)"' -DZJAIL_BUILD_ID='"Z-Jail/$(ZJAIL_VERSION)"'
# Static-PIE by default: self-contained (no libc/loader on the target) and
# ASLR-relocated. STATIC=musl builds the same shape with musl-gcc (the
# small dist binary; kernel UAPI headers come from the system paths after
# musl's own). STATIC=0 builds a dynamic PIE against the system libc.
STATIC ?= 1
ifeq ($(STATIC),musl)
CC = musl-gcc
ZJ_CFLAGS += -idirafter /usr/include -idirafter /usr/include/x86_64-linux-gnu
LDFLAGS := -Wl,-z,now -Wl,-z,relro -static-pie
else ifeq ($(STATIC),1)
LDFLAGS := -Wl,-z,now -Wl,-z,relro -static-pie
else
LDFLAGS := -Wl,-z,now -Wl,-z,relro -pie
endif

SRC := src/log.c src/util.c src/seccomp_bpf.c
SRC += src/audit.c src/sandbox.c src/z_jail.c
OBJ := $(SRC:.c=.o)
TARGET := z_jail

.PHONY: all clean test build_id install uninstall dist stage-packages packages generator check help valgrind-check pre-commit-check lint
all: $(TARGET)
$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) $(ZJ_CFLAGS) -o $@ $^ $(LDFLAGS)
%.o: %.c Makefile VERSION
	$(CC) $(CFLAGS) $(ZJ_CFLAGS) -MMD -MP -c $< -o $@
-include $(SRC:.c=.d)
clean:
	rm -f $(OBJ) $(SRC:.c=.d) $(TARGET)
build_id:
	@printf "Build ID: Z-Jail/$(ZJAIL_VERSION)\n"

PREFIX ?= /usr/local
install: z_jail
	mkdir -p $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/man/man1
	cp z_jail $(DESTDIR)$(PREFIX)/bin/
	cp man/z_jail.1 $(DESTDIR)$(PREFIX)/share/man/man1/

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/z_jail
	rm -f $(DESTDIR)$(PREFIX)/share/man/man1/z_jail.1

dist: z_jail
	mkdir -p _dist
	cp z_jail README.md LICENSE _dist/
	strip _dist/z_jail
	cp -r man completions _dist/
	tar czf _dist/z-jail-$(ZJAIL_VERSION).tar.gz -C _dist z_jail README.md LICENSE man completions

# The Python and Ruby packages embed the sandbox binary; stage it into
# their trees before building a wheel/gem. The copies are ignored by git.
stage-packages: z_jail
	mkdir -p zjail/_bin lib/zjail
	cp z_jail zjail/_bin/z_jail
	cp z_jail lib/zjail/z_jail

# Build the publishable Python wheel and Ruby gem from the musl binary.
# Needs python3-build (+ twine for upload) and a Ruby toolchain.
packages:
	$(MAKE) clean
	$(MAKE) STATIC=musl stage-packages
	strip zjail/_bin/z_jail lib/zjail/z_jail
	rm -rf _dist/packages && mkdir -p _dist/packages
	python3 -m build --wheel --no-isolation --outdir _dist/packages
	gem build zjail.gemspec
	mv zjail-$(ZJAIL_VERSION)-*.gem _dist/packages/
	@ls -l _dist/packages
	@echo "publish (PyPI):     TWINE_USERNAME=__token__ TWINE_PASSWORD=<pypi-token> python3 -m twine upload _dist/packages/*.whl"
	@echo "publish (RubyGems): GEM_HOST_API_KEY=<rubygems-key> gem push _dist/packages/*.gem"

generator:
	$(MAKE) -C tools

pre-commit-check:
	@echo "Checking for tab indentation in C sources..."
	@if grep -rnP '\t' include/ src/ --include="*.c" --include="*.h"; then \
	  echo "tab indentation found; this tree uses 4 spaces"; exit 1; fi
	@echo "OK"


check: z_jail
	@echo "Running smoke check..."
	@out=$$(./z_jail --version); if [ "$$out" != "Z-Jail/$(ZJAIL_VERSION)" ]; then echo "version mismatch: got '$$out', want 'Z-Jail/$(ZJAIL_VERSION)'"; exit 1; fi
	@bash scripts/check_versions.sh
	@echo "OK"

test: z_jail
	$(MAKE) -C tests setup >/dev/null 2>&1
	bash tests/run_tests.sh

help:
	@echo "Targets:"
	@echo "  make          - build z_jail"
	@echo "  make clean    - remove build artifacts"
	@echo "  make check    - smoke test (--version)"
	@echo "  make test     - run full test suite (98 scenarios)"
	@echo "  make install  - install to \$$DESTDIR/usr/local"
	@echo "  make dist     - create release tarball"
	@echo "  make stage-packages - copy the binary into the Python/Ruby package trees"
	@echo "  make packages - build the Python wheel and Ruby gem"
	@echo "  make help     - show this message"

lint:
	@tmp=$$(mktemp -d); trap 'rm -rf $$tmp' EXIT; for f in src/*.c; do $(CC) -fanalyzer -O2 -Wall -Wextra -Werror -Iinclude -c $$f -o $$tmp/$$(basename $$f .c).o || exit 1; done; echo "lint OK"

valgrind-check: z_jail
	@if command -v valgrind >/dev/null 2>&1; then valgrind --leak-check=full --error-exitcode=1 ./z_jail --version; else echo "valgrind not available"; fi


