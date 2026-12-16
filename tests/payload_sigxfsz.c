#include <signal.h>
#include <string.h>
int main(void){
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	if(sigaction(SIGXFSZ, NULL, &sa) < 0) return 43;
	return sa.sa_handler == SIG_IGN ? 42 : 0;
}
