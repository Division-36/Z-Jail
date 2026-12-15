#include <sys/mman.h>
#include <string.h>
#include <unistd.h>
int main(void){
	void *p;
	/* RLIMIT_AS defaults to 256 MiB: a 512 MiB mapping must fail.
	   mmap is used (not malloc) because GCC assumes malloc of a known
	   size succeeds and folds away the NULL check at -O2. */
	p = mmap(NULL, 512UL*1024*1024, PROT_READ|PROT_WRITE,
		MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
	if(p != MAP_FAILED) return 42;
	p = mmap(NULL, 1024UL*1024, PROT_READ|PROT_WRITE,
		MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
	if(p == MAP_FAILED) return 43;
	memset(p, 1, 1024UL*1024);
	munmap(p, 1024UL*1024);
	return 0;
}
