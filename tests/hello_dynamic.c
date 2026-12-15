#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
int main(void){
	char *p = malloc(64);
	if(!p) return 2;
	strcpy(p, "ok");
	struct utsname un;
	if(uname(&un) != 0) return 3;
	struct stat st;
	if(stat("/", &st) != 0) return 4;
	printf("Hello, Dynamic! pid=%ld heap=%s\n", (long)getpid(), p);
	free(p);
	return 0;
}
