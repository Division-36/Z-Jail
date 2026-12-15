#include <unistd.h>
int main(void){
	char buf;
	/* fd 3/4 must be closed by the scrub; fd 1500 is opened by the parent
	   harness before exec'ing z_jail and must also be scrubbed. */
	if(read(3, &buf, 1) != -1) return 42;
	if(read(4, &buf, 1) != -1) return 43;
	if(read(1500, &buf, 1) != -1) return 44;
	return 0;
}
