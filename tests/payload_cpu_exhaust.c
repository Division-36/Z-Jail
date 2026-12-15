#include <unistd.h>
int main(void){
	/* Fork until RLIMIT_NPROC=1 refuses further processes. Intended to
	   run WITHOUT seccomp (clone is not whitelisted); with seccomp the
	   first fork is killed by the filter instead. */
	for(;;){
		if(fork() < 0) return 0;
	}
	return 0;
}
