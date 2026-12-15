#include <fcntl.h>
#include <unistd.h>
int main(void){
	int fd;
	/* Host files must not be visible inside the pivot_root. */
	fd = open("/etc/passwd", O_RDONLY);
	if(fd >= 0) return 42;
	/* The staged rootfs is owned by the operator; the guest (nobody)
	   must not be able to create files in it. */
	fd = open("/bin/created_probe", O_CREAT|O_WRONLY, 0644);
	if(fd >= 0) return 43;
	/* A failed lazy detach would leave the host root at /.pivot_old. */
	fd = open("/.pivot_old/etc/passwd", O_RDONLY);
	if(fd >= 0) return 44;
	return 0;
}
