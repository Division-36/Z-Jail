#include <sys/mman.h>
#include <unistd.h>
int main(void){
	unsigned char *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE,
		MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
	if(p == MAP_FAILED) return 42;
	p[0] = 0xC3;
	/* Must be killed by the filter. Reaching _exit(0) means the
	   mprotect-to-exec ban failed. */
	if(mprotect(p, 4096, PROT_READ|PROT_EXEC) == 0) _exit(0);
	return 43;
}
