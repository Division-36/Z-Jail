#define _GNU_SOURCE
#include <sys/syscall.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void){
	int fd = (int)syscall(SYS_memfd_create, "x", 0);
	unsigned char code[] = { 0xC3 }; /* ret */
	void *p;
	if(fd < 0) return 42;
	if(write(fd, code, 1) != 1) return 43;
	/* memfd_create (319) is in neither profile: this must be killed by
	   the filter under --dynamic. Reaching _exit(0) means the anonymous
	   fd-backed exec trick worked. */
	p = mmap(NULL, 4096, PROT_READ|PROT_EXEC, MAP_PRIVATE, fd, 0);
	if(p == MAP_FAILED) return 44;
	((void (*)(void))p)();
	_exit(0);
	return 0;
}
