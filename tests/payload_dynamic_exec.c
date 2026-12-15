#include <unistd.h>
extern char **environ;
int main(int argc, char **argv){
	char *const args[] = { "/bin/hello_dynamic", "again", NULL };
	(void)argv;
	/* Second incarnation (after execve) just succeeds. */
	if(argc > 1) return 0;
	/* execve is whitelisted in both profiles; the dynamic hello then
	   runs under the same inherited filter. */
	execve("/bin/hello_dynamic", args, environ);
	return 43;
}
