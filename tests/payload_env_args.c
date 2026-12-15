#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv){
	const char *v = getenv("ZJAIL_MARKER");
	if(!v || strcmp(v, "zjail-ok") != 0) return 42;
	if(argc != 3) return 43;
	if(strcmp(argv[1], "hello") != 0) return 44;
	if(strcmp(argv[2], "world") != 0) return 45;
	return 0;
}
