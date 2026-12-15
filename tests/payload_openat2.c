#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
int main(void){
	struct open_how how;
	int fd;
	memset(&how, 0, sizeof(how));
	how.flags = O_RDONLY;
	fd = (int)syscall(SYS_openat2, AT_FDCWD, "/bin/payload_openat2", &how, sizeof(how));
	if(fd < 0) return 2;
	close(fd);
	printf("openat2 ok\n");
	return 0;
}
