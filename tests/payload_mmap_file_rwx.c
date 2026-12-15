#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void){
	int fd = open("/bin/payload_mmap_file_rwx", O_RDONLY);
	void *p;
	if(fd < 0) return 42;
	/* RWX file mapping must be killed by the dynamic profile. */
	p = mmap(NULL, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE, fd, 0);
	if(p == MAP_FAILED) return 43;
	munmap(p, 4096);
	close(fd);
	return 0;
}
