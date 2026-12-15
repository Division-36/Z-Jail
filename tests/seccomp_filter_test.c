#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include "../include/z_jail.h"
#include "../include/seccomp_bpf.h"

static int n_pass, n_fail;
static void pass(const char *name) { n_pass++; printf("  %-40s PASS\n", name); }
static void fail(const char *name, const char *reason) { n_fail++; printf("  %-40s FAIL: %s\n", name, reason); }

static int g_dynamic = 0;
static int setup_filter(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    if (apply_whitelist_profile(g_dynamic) < 0) return -1;
    return 0;
}

/* Blocked syscall test: child installs filter, then calls bad syscall */
static void test_blocked(const char *name, void (*fn)(void)) {
    pid_t pid = fork();
    if (pid < 0) { fail(name, "fork failed"); return; }
    if (pid == 0) {
        if (setup_filter() < 0) _exit(99);
        fn();
        _exit(0);
    }
    int status;
    waitpid(pid, &status, 0);
    if (WIFSIGNALED(status) && WTERMSIG(status) == 31)
        pass(name);
    else if (WIFEXITED(status)) {
        if (WEXITSTATUS(status) == 99)
            fail(name, "filter setup failed");
        else
            fail(name, "exited with 0 (should be killed)");
    } else
        fail(name, "unexpected termination");
}

static void test_allowed(const char *name, void (*fn)(void)) {
    pid_t pid = fork();
    if (pid < 0) { fail(name, "fork failed"); return; }
    if (pid == 0) {
        if (setup_filter() < 0) _exit(99);
        fn();
        _exit(0);
    }
    int status;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        pass(name);
    else if (WIFEXITED(status))
        fail(name, "filter rejected allowed syscall");
    else if (WIFSIGNALED(status))
        fail(name, "was killed unexpectedly");
    else
        fail(name, "unexpected status");
}

static void do_socket(void) { int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd >= 0) close(fd); }
static void do_mmap_bad(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) munmap(p, 4096);
}
static void do_ptrace(void) { ptrace(PTRACE_TRACEME, 0, NULL, NULL); }
static void do_mmap_shared_priv(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) munmap(p, 4096);
}
static void do_mmap_protexec(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) munmap(p, 4096);
}
static void do_openat(void) { int fd = open("/dev/null", O_RDONLY); if (fd >= 0) close(fd); }
static void do_getpid(void) { syscall(SYS_getpid); }
static void do_mmap_good(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) _exit(1);
    munmap(p, 4096);
}
static void do_write(void) { write(STDOUT_FILENO, "", 0); }
static void do_uname(void) { static char buf[1024]; syscall(SYS_uname, buf); }
static void do_mmap_file_exec(void) {
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0) _exit(1);
    void *p = mmap(NULL, 4096, PROT_READ|PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) _exit(1);
    munmap(p, 4096); close(fd);
}
static void do_mprotect_exec(void) {
    void *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) { mprotect(p, 4096, PROT_READ|PROT_EXEC); munmap(p, 4096); }
}
static void do_ioctl_tcgets(void) { static char buf[128]; ioctl(STDOUT_FILENO, 0x802C542Au, buf); }
static void do_ioctl_other(void) { static int v; ioctl(STDOUT_FILENO, 0x541B /*FIONREAD*/, &v); }
static void do_close_range(void) { syscall(436 /*close_range*/, 99, 99, 0); }
static void do_openat2(void) {
    struct { unsigned long long flags, mode, resolve; } how;
    memset(&how, 0, sizeof(how));
    syscall(437 /*openat2*/, AT_FDCWD, "/dev/null", &how, sizeof(how));
}
static void do_prlimit64_high(void) {
    /* new_limit with zero low word but nonzero high word: a 32-bit-only
       NULL check lets this through (kernel then faults on dereference);
       a full 64-bit check must kill the caller with SIGSYS */
    void *p = (void *)0x100000000ULL;
    long r = syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, p, NULL);
    (void)r;
}

int main(void) {
    printf("=== Seccomp Filter Test ===\n");
    test_blocked("socket", do_socket);
    test_blocked("mmap bad flags (MAP_SHARED)", do_mmap_bad);
    test_blocked("mmap PROT_EXEC", do_mmap_protexec);
    test_blocked("ptrace", do_ptrace);
    test_allowed("openat (via glibc open)", do_openat);
    test_blocked("getpid", do_getpid);
    test_blocked("close_range", do_close_range);
    test_blocked("openat2", do_openat2);
    test_allowed("mmap good flags (MAP_PRIVATE|MAP_ANONYMOUS, RW)", do_mmap_good);
    test_blocked("prlimit64 nonzero high word", do_prlimit64_high);
    test_allowed("write", do_write);
    /* dynamic profile: loader file mappings allowed, W^X still enforced */
    g_dynamic = 1;
    test_allowed("dynamic: uname", do_uname);
    test_allowed("dynamic: getpid", do_getpid);
    test_allowed("dynamic: mmap file PROT_EXEC", do_mmap_file_exec);
    test_allowed("dynamic: ioctl TCGETS2", do_ioctl_tcgets);
    test_blocked("dynamic: mmap anon PROT_EXEC", do_mmap_protexec);
    test_blocked("dynamic: mprotect PROT_EXEC", do_mprotect_exec);
    test_blocked("dynamic: ioctl FIONREAD", do_ioctl_other);
    test_blocked("dynamic: socket still blocked", do_socket);
    test_blocked("dynamic: mmap MAP_SHARED anon", do_mmap_bad);
    test_blocked("dynamic: mmap SHARED|PRIVATE|ANON", do_mmap_shared_priv);
    test_allowed("dynamic: close_range", do_close_range);
    test_allowed("dynamic: openat2", do_openat2);
    printf("--- %d passed, %d failed ---\n", n_pass, n_fail);
    return n_fail > 0 ? 1 : 0;
}
