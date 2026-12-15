#include <dirent.h>
#include <stdio.h>
int main(void){
	DIR *d = opendir("/bin");
	struct dirent *e;
	int n = 0;
	if(!d) return 2;
	while((e = readdir(d)) != NULL) n++;
	closedir(d);
	printf("entries=%d\n", n);
	return n > 0 ? 0 : 3;
}
