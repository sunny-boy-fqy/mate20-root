#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/mount.h>
int main(void)
{
	static char buf[1 << 20];
	int fd = open("/capmod.ko", O_RDONLY);
	if (fd < 0) { printf("CAPINIT: open ko: %s\n", strerror(errno)); }
	else {
		ssize_t n = read(fd, buf, sizeof buf);
		close(fd);
		printf("CAPINIT: ko bytes=%zd\n", n); fflush(stdout);
		long r = syscall(SYS_init_module, buf, (unsigned long)n, "");
		printf("CAPINIT: init_module ret=%ld errno=%d (%s)\n", r, errno, strerror(errno));
		fflush(stdout);
	}
	sleep(3); return 0;
	return 0;
}
