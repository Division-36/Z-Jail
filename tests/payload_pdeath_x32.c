#define _GNU_SOURCE
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
int main(void){
	/* x32 ABI: same audit arch, syscall number carries bit 30
	   (x32 prctl = 0x4000009d). The PDEATHSIG guard must strip that
	   bit and kill this attempt; without the mask it is allowed and
	   the protection is disarmed. */
	long r = syscall(0x4000009dUL, PR_SET_PDEATHSIG, 0, 0, 0, 0);
	if(r == 0) return 42;          /* guard missed it: protection disarmed */
	if(errno == ENOSYS) return 44; /* kernel without CONFIG_X86_X32_ABI */
	return 43;
}
