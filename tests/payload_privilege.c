#define _GNU_SOURCE
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <grp.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <net/ethernet.h>
int main(void){
	int fd;
	struct __user_cap_header_struct hdr;
	struct __user_cap_data_struct data[2];
	/* Run WITHOUT seccomp: namespaces + dropped caps alone must hold. */
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if(fd < 0) return 42;
	{ struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
	  sa.sin_family = AF_INET; sa.sin_port = htons(9);
	  sa.sin_addr.s_addr = htonl(0x7f000001UL);
	  /* New netns: loopback is down, host loopback must be unreachable. */
	  if(connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) return 53; }
	close(fd);
	if(getpid() != 1) return 54;
	if(getppid() != 0) return 55;
	/* Packet sockets need CAP_NET_RAW, dropped before exec. */
	fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if(fd >= 0) return 43;
	/* Mount needs CAP_SYS_ADMIN in the owning userns; we have none. */
	if(mount("tmpfs", "/bin", "tmpfs", 0, NULL) == 0) return 44;
	/* Effective/permitted capability sets must be empty. */
	hdr.version = _LINUX_CAPABILITY_VERSION_3;
	hdr.pid = 0;
	data[0].effective = data[0].permitted = data[0].inheritable = 0xFFFFFFFFU;
	data[1].effective = data[1].permitted = data[1].inheritable = 0xFFFFFFFFU;
	if(syscall(SYS_capget, &hdr, data) != 0) return 45;
	if(data[0].effective || data[0].permitted || data[1].effective || data[1].permitted) return 46;
	{ gid_t groups[8]; if(getgroups(8, groups) != 0) return 47; }
	if(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 48;
	/* PR_GET_DUMPABLE is not asserted: the kernel resets dumpability on
	   exec (guest observes the suid_dumpable policy, not the pre-exec
	   PR_SET_DUMPABLE the child applies while still privileged). */
	if(prctl(PR_CAPBSET_READ, CAP_SYS_ADMIN, 0, 0, 0) != 0) return 50;
	if(prctl(PR_CAPBSET_READ, CAP_NET_RAW, 0, 0, 0) != 0) return 51;
	if(prctl(PR_CAPBSET_READ, CAP_DAC_OVERRIDE, 0, 0, 0) != 0) return 52;
	return 0;
}
