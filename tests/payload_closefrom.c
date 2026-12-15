#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
int main(void){
	closefrom(3);
	printf("closefrom ok\n");
	return 0;
}
