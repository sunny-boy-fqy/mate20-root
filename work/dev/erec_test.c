/* One ERECOVERY_WRITE_EVENT(0xad01) call on /dev/hwlog_exception.
 * The driver copies struct erecovery_write_event (1288 bytes: u32 magic +
 * padded struct erecovery_eventobj = 1280) from user space onto its kernel
 * stack.  This is the exact syscall the GhostLock carrier uses. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define ERECOVERY_WRITE_EVENT _IO(0xAD, 1)
#define BUF 1288

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	static unsigned char buf[BUF];
	memset(buf, 0, sizeof(buf));

	int fd = open("/dev/hwlog_exception", O_WRONLY | O_CLOEXEC);
	printf("[e] open=%d errno=%d uid=%d\n", fd, errno, (int)getuid());
	if (fd < 0) return 1;

	errno = 0;
	long r = ioctl(fd, ERECOVERY_WRITE_EVENT, buf);
	int e = errno;
	printf("[e] ioctl(0xad01, 1288B) -> %ld errno=%d (%s)\n", r, e,
	       strerror(e));
	close(fd);
	printf("[e] %s\n", (r == 0) ? "CARRIER-OK" : "CARRIER-DENIED");
	return 0;
}
