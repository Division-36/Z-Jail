#pragma once
#include <signal.h>
#include <sys/types.h>

typedef struct {
    int         report_fd;
    int         seccomp_enforce;
    int         seccomp_dynamic;
    int         seccomp_auto;       /* operator opted into PT_INTERP detection */
    char        pivot_old_name[64]; /* basename only, no '/', set by parent */
    sigset_t    pre_clone_mask;     /* invoker signal mask saved pre-clone */
    int         sigchld_ign;        /* invoker ignored SIGCHLD (1/0) */
    pid_t       parent_host_pid;    /* getpid() before clone */
    char       *root_path;
    char       *exec_path;
    char      **exec_argv;
    char      **exec_envp;
    int         timeout_sec;
    unsigned long long as_limit;
    char       *anchor_cmd;         /* optional external anchor command path */
    int         parent_pidfd;       /* pidfd of the parent, opened pre-clone (-1 if unavailable) */
    int         parent_pipe_rd;     /* read end of the parent-liveness pipe (-1 if unavailable) */
} sandbox_config;

int child_run(void *arg);
int hash_run(void *arg); /* pre-5.6 fingerprint fallback entry (see z_jail.c) */
/* 1 when the parent is dead or already inside its exit path, 0 when it is
   alive and cannot have consumed PDEATHSIG yet, -1 on poll error. */
int parent_gone_poll(int pidfd, int pipe_rd);
