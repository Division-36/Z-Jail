/* Unit tests for the parent-death decision helper (src/sandbox.c).
   The point is the kernel interleaving the pidfd alone cannot observe:
   the exiting parent consumes pdeath_signal BEFORE its pidfd becomes
   readable, but exit_files() (pipe HUP) runs before that read. A HUP
   with a silent pidfd must therefore report "parent gone". */
#define _GNU_SOURCE
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include "../include/sandbox.h"

static int n_pass, n_fail;
static void check(const char *name, int cond){
	if(cond){ n_pass++; printf("  %-48s PASS\n", name); }
	else { n_fail++; printf("  %-48s FAIL\n", name); }
}

int main(void){
	int p[2] = {-1,-1}, q[2] = {-1,-1}, pidfd, cfd;
	pid_t c;
	int st;
	printf("=== Sandbox Unit Test ===\n");
	check("pipe pair created", pipe2(p, O_CLOEXEC) == 0);
	check("open pipe, no pidfd -> alive (0)", parent_gone_poll(-1, p[0]) == 0);
	close(p[1]);
	check("closed write end -> HUP -> gone (1)", parent_gone_poll(-1, p[0]) == 1);
	close(p[0]);

	pidfd = (int)syscall(SYS_pidfd_open, getpid(), 0);
	check("self pidfd opens", pidfd >= 0);
	check("alive pidfd -> alive (0)", parent_gone_poll(pidfd, -1) == 0);

	c = fork();
	if(c == 0){ pause(); _exit(0); }
	cfd = c > 0 ? (int)syscall(SYS_pidfd_open, c, 0) : -1;
	check("child pidfd opens", cfd >= 0);
	if(c > 0){ kill(c, SIGKILL); waitpid(c, &st, 0); }
	check("dead child pidfd -> gone (1)", parent_gone_poll(cfd, -1) == 1);
	if(cfd >= 0) close(cfd);

	check("fresh pipe pair", pipe2(q, O_CLOEXEC) == 0);
	check("both healthy -> alive (0)", parent_gone_poll(pidfd, q[0]) == 0);
	close(q[1]);
	check("HUP wins while pidfd silent -> gone (1)", parent_gone_poll(pidfd, q[0]) == 1);
	close(q[0]);
	if(pidfd >= 0) close(pidfd);

	printf("--- %d passed, %d failed ---\n", n_pass, n_fail);
	return n_fail > 0 ? 1 : 0;
}
