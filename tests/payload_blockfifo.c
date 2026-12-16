#include <fcntl.h>
#include <unistd.h>
int main(void){
	int fd = open("/bin/blockfifo", O_RDONLY); /* blocks: no writer exists */
	if(fd < 0) return 44;
	close(fd);
	return 0;
}
