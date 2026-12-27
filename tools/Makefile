CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra -Werror -std=gnu11

all: seccomp-profile-generator

seccomp-profile-generator: seccomp-profile-generator.c syscalls_x86_64.inc syscalls_aarch64.inc
	$(CC) $(CFLAGS) -o $@ seccomp-profile-generator.c

test: seccomp-profile-generator
	bash test_generator.sh

clean:
	rm -f seccomp-profile-generator

.PHONY: all test clean
