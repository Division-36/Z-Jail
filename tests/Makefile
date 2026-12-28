CC?=gcc
CXX?=g++
CFLAGS?=-static -O2 -g -I../include
DYN_CFLAGS?=-O2 -g -I../include
PAYLOADS:=hello_static payload_chroot_escape payload_cpu_exhaust\
  payload_double_chroot payload_execve_replacement\
  payload_fd_inherited_read payload_mmap_bad_flags payload_mmap_good\
  payload_mmap_prot_exec payload_mmap_self_modify payload_mount_replay\
  payload_ptrace payload_signal_parent payload_socket\
  payload_fds payload_isolation payload_env_args payload_exit42\
  payload_segfault payload_mprotect_exec payload_mmap_file_exec\
  payload_mmap_file_rwx payload_mmap_file_shared payload_alloc_fail\
  payload_open_many payload_privilege payload_dynamic_exec payload_getids\
  payload_memfd_exec payload_mprotect_chain payload_exit255 payload_spin\
  payload_sigxfsz payload_sigterm42 payload_blockfifo payload_pdeath_disarm\
  payload_pdeath_x32
DYN_PAYLOADS:=hello_dynamic payload_readdir payload_dlopen payload_closefrom payload_openat2
.PHONY:all clean setup
all: build/.stamp $(PAYLOADS) $(DYN_PAYLOADS) payload_fd_inherited_read_dyn payload_pthread payload_cpp blake2b_known seccomp_filter_test util_unit_test audit_unit_test seccomp_emitter_test sandbox_unit_test gen_profile_test
build/.stamp:
	mkdir -p build
	touch $@
$(PAYLOADS):%:%.c
	$(CC) $(CFLAGS) -o build/$@ $<
$(DYN_PAYLOADS):%:%.c
	$(CC) $(DYN_CFLAGS) -o build/$@ $<
payload_fd_inherited_read_dyn:payload_fd_inherited_read.c
	$(CC) $(DYN_CFLAGS) -o build/payload_fd_inherited_read_dyn payload_fd_inherited_read.c
payload_pthread:payload_pthread.c
	$(CC) $(DYN_CFLAGS) -pthread -o build/payload_pthread payload_pthread.c
payload_cpp:payload_cpp.cpp
	$(CXX) -O2 -g -o build/payload_cpp payload_cpp.cpp
blake2b_known:build/.stamp blake2b_known.c ../src/util.c ../include/util.h
	$(CC) $(CFLAGS) -o build/blake2b_known blake2b_known.c ../src/util.c
seccomp_filter_test:build/.stamp seccomp_filter_test.c ../src/seccomp_bpf.c ../src/log.c ../include/*.h
	$(CC) $(CFLAGS) -o build/seccomp_filter_test seccomp_filter_test.c ../src/seccomp_bpf.c ../src/log.c
util_unit_test:build/.stamp util_unit_test.c ../src/util.c ../include/util.h
	$(CC) -O2 -g -I../include -o build/util_unit_test util_unit_test.c ../src/util.c
audit_unit_test:build/.stamp audit_unit_test.c ../src/audit.c ../src/util.c ../src/log.c ../include/*.h
	$(CC) -O2 -g -I../include -o build/audit_unit_test audit_unit_test.c ../src/audit.c ../src/util.c ../src/log.c
seccomp_emitter_test:build/.stamp seccomp_emitter_test.c ../src/seccomp_bpf.c ../src/log.c ../include/*.h
	$(CC) -O2 -g -I../include -Wl,--wrap=prctl -o build/seccomp_emitter_test seccomp_emitter_test.c ../src/seccomp_bpf.c ../src/log.c
build/gen_profile.c: ../tools/example.policy ../tools/seccomp-profile-generator
	../tools/seccomp-profile-generator ../tools/example.policy --c $@
build/gen_profile.o: build/gen_profile.c
	$(CC) $(CFLAGS) -c -o $@ build/gen_profile.c
../tools/seccomp-profile-generator: ../tools/seccomp-profile-generator.c ../tools/syscalls_x86_64.inc ../tools/syscalls_aarch64.inc
	$(MAKE) -C ../tools
gen_profile_test:build/.stamp gen_profile_test.c ../src/seccomp_bpf.c ../src/log.c build/gen_profile.o ../include/*.h
	$(CC) $(CFLAGS) -DZJAIL_GENERATED_PROFILE -Wl,--wrap=prctl -o build/gen_profile_test gen_profile_test.c ../src/seccomp_bpf.c ../src/log.c build/gen_profile.o
sandbox_unit_test:build/.stamp sandbox_unit_test.c ../src/sandbox.c ../src/seccomp_bpf.c ../src/log.c ../src/util.c ../include/*.h
	$(CC) -O2 -g -I../include -o build/sandbox_unit_test sandbox_unit_test.c ../src/sandbox.c ../src/seccomp_bpf.c ../src/log.c ../src/util.c
setup:all
	for d in hello execve hello_dynamic fd_inh mmap_bad mmap_good mmap_protexec mmap_self ptrace socket chroot dbl_chroot mount cpu_exh signal self_hash_match self_hash_mismatch dynchain fdhigh isolation envargs exit42 segfault mprotect_exec mmap_file_exec mmap_file_rwx mmap_file_shared allocfail openmany privilege getids dyn_nolibs memfdexec mprotect_chain exit255 dyn_nolibc nonexec dynreaddir dyncpp dyndlopen dynthread spin dynclosefrom dynopenat2 abslink sigxfsz sigterm42 blockfifo pdeathdisarm pdeathx32; do mkdir -p "build/roots/$$d/bin"; done
	cp build/hello_static build/roots/hello/bin/
	cp build/payload_execve_replacement build/roots/execve/bin/
	cp build/hello_static build/roots/execve/bin/target
	cp build/hello_dynamic build/roots/hello_dynamic/bin/
	cp build/payload_fd_inherited_read build/roots/fd_inh/bin/
	cp build/payload_fd_inherited_read_dyn build/roots/fd_inh/bin/
	cp build/payload_mmap_bad_flags build/roots/mmap_bad/bin/
	cp build/payload_mmap_good build/roots/mmap_good/bin/
	cp build/payload_mmap_prot_exec build/roots/mmap_protexec/bin/
	cp build/payload_mmap_self_modify build/roots/mmap_self/bin/
	cp build/payload_ptrace build/roots/ptrace/bin/
	cp build/payload_socket build/roots/socket/bin/
	cp build/payload_chroot_escape build/roots/chroot/bin/
	cp build/payload_double_chroot build/roots/dbl_chroot/bin/
	cp build/payload_mount_replay build/roots/mount/bin/
	cp build/payload_cpu_exhaust build/roots/cpu_exh/bin/
	cp build/payload_signal_parent build/roots/signal/bin/
	cp build/hello_static build/roots/self_hash_match/bin/
	cp build/hello_static build/roots/self_hash_mismatch/bin/
	cp build/payload_fds build/roots/fdhigh/bin/
	cp build/payload_isolation build/roots/isolation/bin/
	cp build/payload_env_args build/roots/envargs/bin/
	cp build/payload_exit42 build/roots/exit42/bin/
	cp build/payload_segfault build/roots/segfault/bin/
	cp build/payload_mprotect_exec build/roots/mprotect_exec/bin/
	cp build/payload_mmap_file_exec build/roots/mmap_file_exec/bin/
	cp build/payload_mmap_file_rwx build/roots/mmap_file_rwx/bin/
	cp build/payload_mmap_file_shared build/roots/mmap_file_shared/bin/
	cp build/payload_alloc_fail build/roots/allocfail/bin/
	cp build/payload_open_many build/roots/openmany/bin/
	cp build/payload_privilege build/roots/privilege/bin/
	cp build/payload_getids build/roots/getids/bin/
	cp build/payload_dynamic_exec build/roots/dynchain/bin/
	cp build/hello_dynamic build/roots/dyn_nolibs/bin/
	cp build/payload_memfd_exec build/roots/memfdexec/bin/
	cp build/payload_mprotect_chain build/roots/mprotect_chain/bin/
	cp build/payload_exit255 build/roots/exit255/bin/
	cp build/payload_exit42 build/roots/nonexec/bin/
	chmod 0644 build/roots/nonexec/bin/payload_exit42
	cp build/payload_spin build/roots/spin/bin/
	cp build/payload_sigxfsz build/roots/sigxfsz/bin/
	cp build/payload_sigterm42 build/roots/sigterm42/bin/
	cp build/payload_blockfifo build/roots/blockfifo/bin/
	cp build/payload_pdeath_disarm build/roots/pdeathdisarm/bin/
	cp build/payload_pdeath_x32 build/roots/pdeathx32/bin/
	@test -p build/roots/blockfifo/bin/blockfifo || mkfifo build/roots/blockfifo/bin/blockfifo
	mkdir -p build/roots/abslink/usr/bin
	cp build/payload_exit42 build/roots/abslink/usr/bin/tool
	ln -sf /usr/bin/tool build/roots/abslink/bin/tool
	bash _setup_dynamic.sh
clean:;rm -rf build/
