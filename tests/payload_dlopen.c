#include <dlfcn.h>
#include <stdio.h>
int main(void){
	void *h = dlopen("libm.so.6", RTLD_NOW);
	double (*s)(double);
	if(!h){ printf("dlopen fail: %s\n", dlerror()); return 2; }
	s = (double (*)(double))dlsym(h, "sqrt");
	if(!s) return 3;
	printf("sqrt=%f\n", s(16.0));
	return 0;
}
