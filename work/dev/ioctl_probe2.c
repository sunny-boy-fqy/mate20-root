/* Is ioctl denied only on hwlog_exception, or generally?  ASHMEM_GET_SIZE is a
 * harmless query on an already-open node. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>
#define ASHMEM_GET_SIZE _IO('a', 4)
#define ASHMEM_SET_NAME _IOW('a', 1, char[256])
int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	int fd = open("/dev/ashmem", O_RDWR | O_CLOEXEC);
	printf("[a] open ashmem=%d errno=%d\n", fd, errno);
	if (fd >= 0) {
		char name[256] = "probe";
		errno = 0;
		printf("[a] SET_NAME=%d errno=%d\n", (int)ioctl(fd, ASHMEM_SET_NAME, name), errno);
		errno = 0;
		printf("[a] GET_SIZE=%d errno=%d\n", (int)ioctl(fd, ASHMEM_GET_SIZE, 0), errno);
		close(fd);
	}
	int p[2];
	printf("[a] pipe=%d errno=%d\n", pipe(p), errno);
	if (p[0] >= 0) { close(p[0]); close(p[1]); }
	return 0;
}
