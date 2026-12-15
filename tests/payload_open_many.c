#include <fcntl.h>
#include <errno.h>
int main(void){
	int count = 0, fd;
	/* RLIMIT_NOFILE=16 with stdio on 0,1,2 leaves room for 13 opens. */
	while((fd = open("/bin/payload_open_many", O_RDONLY)) >= 0){
		count++;
		if(count > 64) return 42;
	}
	if(errno != EMFILE) return 43;
	if(count < 10 || count > 13) return 44;
	return 0;
}
