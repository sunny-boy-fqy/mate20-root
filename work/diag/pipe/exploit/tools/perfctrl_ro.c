/* The /dev/hisi_perf_ctrl node came out 0644, not 0666.  Test whether uid 2000
 * can at least READ it (O_RDONLY) -- that would still be a readback path into
 * kernel-owned state.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/ioctl.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char p[64];
    snprintf(p, sizeof p, "/dev/mc_110");
    unlink(p);
    mknod(p, S_IFCHR | 0666, makedev(10, 110));
    struct stat st;
    if (stat(p, &st) == 0) printf("[pr] mode=%o\n", st.st_mode & 07777);

    if (setgid(2000) || setuid(2000)) { printf("[pr] setuid failed\n"); return 1; }
    printf("[pr] uid=%d\n", getuid());
    int fd = open(p, O_RDONLY);
    printf("[pr] O_RDONLY -> %d (%s)\n", fd, fd < 0 ? strerror(errno) : "OK");
    if (fd >= 0) {
        unsigned long buf[8];
        memset(buf, 0xcc, sizeof buf);
        errno = 0;
        long r = ioctl(fd, _IOC(_IOC_NONE, 'x', 23, 8), buf); /* GET_DEV_CAP */
        printf("[pr] ioctl GET_DEV_CAP -> %ld errno=%d (%s) out=", r, errno, strerror(errno));
        for (int i = 0; i < 2; i++) printf("%016lx ", buf[i]);
        printf("\n");
        fflush(stdout);
        close(fd);
    }
    fd = open("/dev/hisi_perf_ctrl", O_RDONLY);
    printf("[pr] real node O_RDONLY -> %d (%s)\n", fd, fd < 0 ? strerror(errno) : "OK");
    if (fd >= 0) close(fd);
    printf("[pr] done\n");
    return 0;
}
