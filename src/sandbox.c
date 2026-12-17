#include "z_jail.h"
#include <sys/resource.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <dirent.h>
#include <grp.h>
#include <linux/securebits.h>
#include <linux/limits.h>
#include <poll.h>

static int pivot_into(const char *new_root, const char *name)
{
    char put_old[PATH_MAX];  /* host path: "<new_root>/<used>" */
    char used[128];          /* basename actually used (name, or name.<n>) */
    char guest_old[160];     /* "/<used>" — valid only after pivot_root */
    int created = 0, attempt, n;
    struct stat st;
    if (!name || !*name || strchr(name, '/')) return -1; /* parent-generated; defence in depth */
    for (attempt = 0; attempt < 8; attempt++) {
        n = (attempt == 0) ? snprintf(used, sizeof(used), "%s", name)
                           : snprintf(used, sizeof(used), "%s.%d", name, attempt);
        if (n < 0 || n >= (int)sizeof(used)) return -1;
        n = snprintf(put_old, sizeof(put_old), "%s/%s", new_root, used);
        if (n < 0 || n >= (int)sizeof(put_old)) return -1;
        if (mkdir(put_old, 0755) == 0) { created = 1; break; }
        if (errno == EEXIST) continue;   /* collision: next suffix changes the name */
        if (errno == EROFS) break;       /* read-only root: fallback below */
        axiom_log(LOG_ERROR,"pivot: mkdir %s: %s\n",put_old,strerror(errno));
        return -1;
    }
    if (!created) {
        if (errno != EROFS) return -1;   /* collisions exhausted: fail closed */
        /* Read-only-root fallback: the operator pre-created the fixed
           name; use it iff it already exists as a directory. */
        if (snprintf(used, sizeof(used), ".pivot_old") >= (int)sizeof(used)) return -1;
        if (snprintf(put_old, sizeof(put_old), "%s/.pivot_old", new_root) >= (int)sizeof(put_old)) return -1;
        if (stat(put_old, &st) < 0 || !S_ISDIR(st.st_mode)) return -1;
    }
    n = snprintf(guest_old, sizeof(guest_old), "/%s", used);
    if (n < 0 || n >= (int)sizeof(guest_old)) { if (created) rmdir(put_old); return -1; }
    if (mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL)<0)
        { axiom_log(LOG_ERROR,"pivot: make-rprivate: %s\n",strerror(errno)); if (created) rmdir(put_old); return -1; }
    if (mount(new_root,new_root,NULL,MS_BIND|MS_REC,NULL)<0)
        { axiom_log(LOG_ERROR,"pivot: bind mount: %s\n",strerror(errno)); if (created) rmdir(put_old); return -1; }
    if (syscall(SYS_pivot_root,new_root,put_old)<0)
        { axiom_log(LOG_ERROR,"pivot: pivot_root: %s\n",strerror(errno)); if (created) rmdir(put_old); return -1; }
    if (chdir("/")<0)
        { axiom_log(LOG_ERROR,"pivot: chdir /: %s\n",strerror(errno)); return -1; }
    /* Fail closed: a failed detach would leave the host root mounted
       inside the jail, reachable by the guest. */
    if (umount2(guest_old,MNT_DETACH)<0)
        { axiom_log(LOG_ERROR,"pivot: umount: %s\n",strerror(errno)); return -1; }
    rmdir(guest_old); /* unchecked: fails EROFS in the read-only fallback, as before */
    return 0;
}

static int drop_caps(void)
{
    struct __user_cap_header_struct cap_hdr;
    struct __user_cap_data_struct cap_data[2];
    int cap;
    /* Drop supplementary groups first (still privileged): setgid/setuid
       alone would keep the operator's groups (e.g. root's) in the guest. */
    if (setgroups(0, NULL) < 0)
        { axiom_log(LOG_ERROR,"caps: setgroups: %s\n",strerror(errno)); return -1; }
    /* Empty the capability bounding set while CAP_SETPCAP is still held,
       so no exec'd file capability could ever raise privileges. */
    for (cap = 0; cap <= CAP_LAST_CAP; cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0 && errno != EINVAL)
            { axiom_log(LOG_ERROR,"caps: capbset drop %d: %s\n",cap,strerror(errno)); return -1; }
    }
    /* Securebits must be set while CAP_SETPCAP is still effective
       (before setuid/capset zeroing, where the call would always fail). */
    if (prctl(PR_SET_SECUREBITS,
        SECBIT_KEEP_CAPS_LOCKED|SECBIT_NO_SETUID_FIXUP|SECBIT_NO_SETUID_FIXUP_LOCKED
        |SECBIT_NOROOT|SECBIT_NOROOT_LOCKED, 0,0,0) < 0)
        { axiom_log(LOG_ERROR,"caps: securebits: %s\n",strerror(errno)); return -1; }
    if (setgid(65534) < 0 || setuid(65534) < 0)
        { axiom_log(LOG_ERROR,"caps: setuid: %s\n",strerror(errno)); return -1; }
    memset(&cap_hdr,0,sizeof(cap_hdr));
    memset(cap_data,0,sizeof(cap_data));
    cap_hdr.version = _LINUX_CAPABILITY_VERSION_3;
    cap_hdr.pid = 0;
    if (syscall(SYS_capset, &cap_hdr,cap_data)<0)
        { axiom_log(LOG_ERROR,"caps: capset: %s\n",strerror(errno)); return -1; }
    return 0;
}

static void scrub_fds(int keep, int keep2)
{
    /* Close every inherited fd above stderr except keep/keep2 (the report
       pipe and, in child_run, the parent pidfd used for the
       parent-death recheck after the credential drop; -1 = none).
       close_range(2) first (kernel >= 5.9): ranges are closed around
       each kept fd so a kept fd is never inside a closed range.
       Fallbacks: /proc/self/fd scan (error-checked), then a loop bounded
       by the inherited soft RLIMIT_NOFILE (scrub runs before it is
       lowered). */
#ifdef SYS_close_range
    {
        unsigned int keeps[2];
        unsigned int start = 3U;
        int ok = 1, nk = 0, i;
        if (keep >= 3) keeps[nk++] = (unsigned int)keep;
        if (keep2 >= 3) keeps[nk++] = (unsigned int)keep2;
        if (nk == 2 && keeps[0] > keeps[1]) { unsigned int t = keeps[0]; keeps[0] = keeps[1]; keeps[1] = t; }
        for (i = 0; i < nk; i++) {
            if (keeps[i] >= start && syscall(SYS_close_range, start, keeps[i] - 1U, 0U) < 0) { ok = 0; break; }
            start = keeps[i] + 1U;
        }
        if (ok && syscall(SYS_close_range, start, ~0U, 0U) < 0) ok = 0;
        if (ok) return;
    }
#endif
    {
        DIR *d = opendir("/proc/self/fd");
        if (d) {
            int dfd = dirfd(d);
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                int fd;
                if (de->d_name[0] == '.') continue;
                fd = atoi(de->d_name);
                if (fd > 2 && fd != keep && fd != keep2 && fd != dfd) close(fd);
            }
            {
                int scan_err = (errno != 0);
                closedir(d);
                if (!scan_err) return;
            }
        }
    }
    {
        struct rlimit rl;
        rlim_t lim = 1024, i;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur > 3 && rl.rlim_cur != RLIM_INFINITY)
            lim = rl.rlim_cur;
        for (i = 3; i < lim; i++) if ((int)i != keep && (int)i != keep2) close((int)i);
    }
}

int child_run(void *arg)
{
    sandbox_config *cfg = (sandbox_config *)arg;
    struct rlimit rl;
    /* Arm parent-death first (SIGKILL is the only signal that reaches a
       PID-namespace init from the ancestor namespace), then best-effort
       liveness check for death before arming, then restore the invoker's
       signal mask and SIGCHLD disposition so nothing the parent staged
       pre-clone leaks across execve into the guest. */
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    /* Liveness via the host procfs (still root creds here): ENOENT = dead. */
    if (cfg->parent_host_pid > 0) {
        struct stat st;
        char procpath[64];
        snprintf(procpath, sizeof(procpath), "/proc/%ld", (long)cfg->parent_host_pid);
        if (stat(procpath, &st) < 0 && errno == ENOENT) _exit(AXIOM_CHILD_ERR_SETUP);
    }
    (void)sigprocmask(SIG_SETMASK, &cfg->pre_clone_mask, NULL);
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = cfg->sigchld_ign ? SIG_IGN : SIG_DFL;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        (void)sigaction(SIGCHLD, &sa, NULL);
    }
    /* Scrub before lowering RLIMIT_NOFILE: opendir("/proc/self/fd") needs
       a free fd slot even when the parent inherited a crowded fd table. */
    scrub_fds(cfg->report_fd, cfg->parent_pidfd);
    rl.rlim_cur=16;rl.rlim_max=16;
    if(setrlimit(RLIMIT_NOFILE,&rl)<0){_exit(AXIOM_CHILD_ERR_SETUP);}
    rl.rlim_cur=cfg->as_limit;rl.rlim_max=cfg->as_limit;
    if(setrlimit(RLIMIT_AS,&rl)<0){_exit(AXIOM_CHILD_ERR_SETUP);}
    rl.rlim_cur=(rlim_t)cfg->timeout_sec;rl.rlim_max=(rlim_t)cfg->timeout_sec;
    if(setrlimit(RLIMIT_CPU,&rl)<0){_exit(AXIOM_CHILD_ERR_SETUP);}
    rl.rlim_cur=1;rl.rlim_max=1;
    if(setrlimit(RLIMIT_NPROC,&rl)<0){_exit(AXIOM_CHILD_ERR_SETUP);}
    axiom_log(LOG_DEBUG,"child: rlimits + fd scrub done\n");
    if(prctl(PR_SET_DUMPABLE,0,0,0,0)<0){_exit(AXIOM_CHILD_ERR_SETUP);}
    if(pivot_into(cfg->root_path, cfg->pivot_old_name)<0){_exit(AXIOM_CHILD_ERR_PERM);}
    axiom_log(LOG_DEBUG,"child: pivot_root done\n");
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)<0){_exit(AXIOM_CHILD_ERR_SETUP);}
    if(drop_caps()<0){_exit(AXIOM_CHILD_ERR_CAP);}
    axiom_log(LOG_DEBUG,"child: capabilities dropped\n");
    /* The credential change in drop_caps clears PDEATHSIG in the kernel
       (verified empirically: setuid disarms it), so re-arm after the drop.
       The setuid->re-arm window is closed race-free by rechecking parent
       liveness through the pidfd the parent opened on itself before the
       clone: poll it AFTER re-arming. If the parent died anywhere up to
       the poll, the pidfd reads POLLIN and we exit; if it dies after the
       poll, the re-armed PDEATHSIG delivers SIGKILL. (Post-drop probes
       via /proc or kill() from inside the namespace are unreliable:
       hidepid hides the parent and numbers are namespace-translated.)
       The poll runs before any seccomp filter is installed because the
       whitelist profiles do not include poll; the pidfd is closed here
       so it never crosses execve into the guest. */
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    if(cfg->parent_pidfd >= 0) {
        struct pollfd pfd;
        int pr;
        pfd.fd = cfg->parent_pidfd; pfd.events = POLLIN; pfd.revents = 0;
        do { pr = poll(&pfd, 1, 0); } while (pr < 0 && errno == EINTR);
        close(cfg->parent_pidfd); cfg->parent_pidfd = -1;
        if (pr < 0 || (pr > 0 && (pfd.revents & (POLLIN|POLLHUP|POLLERR))))
            _exit(AXIOM_CHILD_ERR_SETUP);
    }
    if(cfg->seccomp_enforce && apply_whitelist_profile(cfg->seccomp_dynamic)<0){_exit(AXIOM_CHILD_ERR_SECCOMP);}
    if(!cfg->seccomp_enforce && apply_pdeath_guard()<0){_exit(AXIOM_CHILD_ERR_SECCOMP);}
    {unsigned char ready=1; ssize_t w;
     do { w = write(cfg->report_fd,&ready,1); } while(w<0 && errno==EINTR);
     (void)w;}
    execve(cfg->exec_path,cfg->exec_argv,cfg->exec_envp);
    _exit(AXIOM_CHILD_ERR_EXEC);
}

/* Fingerprint fallback for kernels without openat2 (<5.6): performs the
   identical pivot, then hashes the target by fd with jail resolution and
   reports one 33-byte frame ('H'+digest or 'U') on the report pipe. Runs
   no guest code, sets no RLIMIT_CPU (hash CPU is charged here, never to
   the guest), and never execs. */
int hash_run(void *arg)
{
    sandbox_config *cfg = (sandbox_config *)arg;
    unsigned char frame[33];
    int fd;
    struct stat st;
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    memset(frame, 0, sizeof(frame));
    frame[0] = 'U';
    scrub_fds(cfg->report_fd, -1);
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0) goto out;
    if (pivot_into(cfg->root_path, cfg->pivot_old_name) < 0) goto out;
    fd = open(cfg->exec_path, O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (fd < 0) goto out;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)
        || axiom_blake2b_fd(fd, frame + 1) < 0) { close(fd); goto out; }
    close(fd);
    frame[0] = 'H';
out:
    {
        size_t done = 0;
        while (done < sizeof(frame)) {
            ssize_t w = write(cfg->report_fd, frame + done, sizeof(frame) - done);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) break;
            done += (size_t)w;
        }
    }
    _exit(0);
}
