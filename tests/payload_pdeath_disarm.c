#define _GNU_SOURCE
#include <sys/prctl.h>
#include <signal.h>
int main(void){
	/* Run WITHOUT seccomp: the minimal PDEATHSIG guard must stop the
	   guest from disarming the parent-death protection armed pre-exec.
	   If the disarm call returns at all, the protection must still be
	   SIGKILL (0); a cleared protection (42) means the guard failed. */
	if(prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0) < 0) return 43;
	if(prctl(PR_GET_PDEATHSIG, 0, 0, 0, 0) != SIGKILL) return 42;
	return 0;
}
