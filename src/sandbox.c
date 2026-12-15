#include "z_jail.h"
#include <sys/resource.h>
#include <sys/mount.h>
#include <dirent.h>
#include <grp.h>
#include <linux/securebits.h>
#include <linux/limits.h>

static int pivot_into(const char *new_root)
{
    char put_old[PATH_MAX];
    if (snprintf(put_old, sizeof(put_old), "%s/.pivot_old", new_root) >= (int)sizeof(put_old))
        { axiom_log(LOG_ERROR,"pivot: root path too long\n"); return -1; }
    if (mkdir(put_old,0755)<0 && errno!=EEXIST)
        { axiom_log(LOG_ERROR,"pivot: mkdir %s: %s\n",put_old,strerror(errno)); return -1; }
    if (mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL)<0)
        { axiom_log(LOG_ERROR,"pivot: make-rprivate: %s\n",strerror(errno)); return -1; }
    if (mount(new_root,new_root,NULL,MS_BIND|MS_REC,NULL)<0)
        { axiom_log(LOG_ERROR,"pivot: bind mount: %s\n",strerror(errno)); return -1; }
    if (syscall(SYS_pivot_root,new_root,put_old)<0)
        { axiom_log(LOG_ERROR,"pivot: pivot_root: %s\n",strerror(errno)); return -1; }
    if (chdir("/")<0)
        { axiom_log(LOG_ERROR,"pivot: chdir /: %s\n",strerror(errno)); return -1; }
    /* Fail closed: a failed detach would leave the host root mounted
       inside the jail under /.pivot_old, reachable by the guest. */
    if (umount2("/.pivot_old",MNT_DETACH)<0)
        { axiom_log(LOG_ERROR,"pivot: umount: %s\n",strerror(errno)); return -1; }
    rmdir("/.pivot_old");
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

static void scrub_fds(int keep)
{
    /* Close every inherited fd above stderr except the report pipe. The
       /proc/self/fd scan covers fds the fixed 3..1023 loop used to miss;
       fall back to that loop if /proc is unavailable in this namespace. */
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        int dfd = dirfd(d);
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            int fd;
            if (de->d_name[0] == '.') continue;
            fd = atoi(de->d_name);
            if (fd > 2 && fd != keep && fd != dfd) close(fd);
        }
        closedir(d);
        return;
    }
    { int i; for (i = 3; i < 1024; i++) if (i != keep) close(i); }
}

int child_run(void *arg)
{
    sandbox_config *cfg = (sandbox_config *)arg;
    struct rlimit rl;
    /* Scrub before lowering RLIMIT_NOFILE: opendir("/proc/self/fd") needs
       a free fd slot even when the parent inherited a crowded fd table. */
    scrub_fds(cfg->report_fd);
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
    if(pivot_into(cfg->root_path)<0){_exit(AXIOM_CHILD_ERR_PERM);}
    axiom_log(LOG_DEBUG,"child: pivot_root done\n");
    if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)<0){_exit(AXIOM_CHILD_ERR_SETUP);}
    if(drop_caps()<0){_exit(AXIOM_CHILD_ERR_CAP);}
    axiom_log(LOG_DEBUG,"child: capabilities dropped\n");
    if(cfg->seccomp_enforce && apply_whitelist_profile(cfg->seccomp_dynamic)<0){_exit(AXIOM_CHILD_ERR_SECCOMP);}
    {unsigned char ready=1; ssize_t w;
     do { w = write(cfg->report_fd,&ready,1); } while(w<0 && errno==EINTR);
     (void)w;}
    execve(cfg->exec_path,cfg->exec_argv,cfg->exec_envp);
    _exit(AXIOM_CHILD_ERR_EXEC);
}
