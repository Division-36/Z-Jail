#include <pthread.h>
#include <stdio.h>
static void *f(void *x){
	(void)x;
	return 0;
}
int main(void){
	pthread_t t;
	/* Threads are outside the dynamic profile scope (clone is not
	   whitelisted and RLIMIT_NPROC=1): creation must be killed. */
	if(pthread_create(&t, NULL, f, NULL)) return 2;
	if(pthread_join(t, NULL)) return 3;
	printf("thread ok\n");
	return 0;
}
