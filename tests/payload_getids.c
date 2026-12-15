#include <unistd.h>
#include <string.h>
int main(void){
	char cwd[64];
	/* After drop_caps the guest runs as nobody:nogroup, cwd == "/".
	   The getuid family + getcwd syscalls exist only in dynamic-v1. */
	if(getuid() != 65534 || geteuid() != 65534) return 42;
	if(getgid() != 65534 || getegid() != 65534) return 43;
	if(!getcwd(cwd, sizeof(cwd))) return 44;
	if(strcmp(cwd, "/") != 0) return 45;
	if(getpid() != 1) return 46; /* guest is pid 1 in its PID namespace */
	return 0;
}
