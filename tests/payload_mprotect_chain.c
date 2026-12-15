#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void){
	int fd = open("/bin/payload_mprotect_chain", O_RDONLY);
	unsigned char *p;
	if(fd < 0) return 42;
	/* RX file mapping: allowed under --dynamic. */
	p = mmap(NULL, 4096, PROT_READ|PROT_EXEC, MAP_PRIVATE, fd, 0);
	if(p == MAP_FAILED) return 43;
	/* RX -> RW: allowed (no exec bit added). */
	if(mprotect(p, 4096, PROT_READ|PROT_WRITE) != 0) return 44;
	p[0] = 0xC3;
	/* RW -> RX: must be killed by the no-exec mprotect rule even on a
	   file-backed mapping. _exit(0) means the ban failed. */
	if(mprotect(p, 4096, PROT_READ|PROT_EXEC) == 0) _exit(0);
	return 45;
}
