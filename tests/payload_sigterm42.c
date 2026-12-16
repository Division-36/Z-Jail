#include <signal.h>
#include <string.h>
static volatile sig_atomic_t got = 0;
static void handler(int sig){
	(void)sig;
	got = 1;
}
int main(void){
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	if(sigaction(SIGTERM, &sa, NULL) < 0) return 43;
	while(!got) __asm__ volatile("");
	return 42;
}
