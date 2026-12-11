/* Which ioctls does /dev/hwlog_exception accept for uid 2000?  Harmless:
 * only queries the buffer size and tries to enable/disable fd watchpoints. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define FDLEAK_MAGIC 0x5366FEFA
#define L_GET_BUF_SIZE _IO(0xAE, 1)
#define FD_ENABLE      _IO(0xAC, 1)
#define FD_DISABLE     _IO(0xAC, 2)
#define FD_GET_STACK   _IO(0xAC, 3)

struct fdleak_op { int magic, pid, wp_mask; };

static void try_open(const char *how, int flags)
{
	int fd = open("/dev/hwlog_exception", flags | O_CLOEXEC);
	printf("[p] open %-8s -> %d errno=%d\n", how, fd, errno);
	if (fd >= 0) close(fd);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	try_open("O_WRONLY", O_WRONLY);
	try_open("O_RDONLY", O_RDONLY);
	try_open("O_RDWR", O_RDWR);

	int fd = open("/dev/hwlog_exception", O_WRONLY | O_CLOEXEC);
	printf("[p] fd=%d errno=%d\n", fd, errno);
	if (fd < 0) return 1;

	errno = 0;
	long r = ioctl(fd, L_GET_BUF_SIZE, 0);
	printf("[p] LOGGER_GET_LOG_BUF_SIZE -> %ld errno=%d\n", r, errno);

	for (int wp = 2; wp <= 6; wp++) {
		struct fdleak_op op = { FDLEAK_MAGIC, (int)getpid(), 1 << wp };
		errno = 0;
		r = ioctl(fd, FD_ENABLE, &op);
		printf("[p] FDLEAK_ENABLE wp=%d -> %ld errno=%d\n", wp, r, errno);
		if (r == 0) {
			errno = 0;
			long g = ioctl(fd, FD_DISABLE, &op);
			printf("[p]   disable -> %ld errno=%d\n", g, errno);
		}
	}
	errno = 0;
	r = ioctl(fd, FD_GET_STACK, 0);
	printf("[p] FDLEAK_GET_STACK(null) -> %ld errno=%d\n", r, errno);
	close(fd);
	return 0;
}
