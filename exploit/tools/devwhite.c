/* Is the EACCES a general restriction on unknown misc nodes, or specific to
 * hisi_perf_ctrl?  Create several 0666 misc nodes from /proc/misc minors and
 * see which uid 2000 can open.  CONFIG_CGROUP_DEVICE is not set, so this also
 * tests whether something else (e.g. a vendor device access layer) is at work.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int MINOR_LIST[5];
static void try_open(int minor, const char *tag)
{
    char path[64];
    snprintf(path, sizeof path, "/tmp/mc_%d", minor);
    int fd = open(path, O_RDWR);
    printf("[dw] %-16s minor %-4d -> %d (%s)\n", tag, minor, fd,
           fd < 0 ? strerror(errno) : "OK");
    if (fd >= 0) close(fd);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const int minors[] = {108, 109, 110, 111, 112};
    for (int i = 0; i < 5; i++) MINOR_LIST[i] = minors[i];

    for (int i = 0; i < 5; i++) {
        char path[64];
        snprintf(path, sizeof path, "/tmp/mc_%d", MINOR_LIST[i]);
        unlink(path);
        if (mknod(path, S_IFCHR | 0666, makedev(10, MINOR_LIST[i])) != 0)
            printf("[dw] mknod minor %d: %s\n", MINOR_LIST[i], strerror(errno));
    }

    if (setgid(2000) || setuid(2000)) { printf("[dw] setuid failed\n"); return 1; }
    printf("[dw] now uid=%d\n", getuid());

    for (int i = 0; i < 5; i++) try_open(MINOR_LIST[i], "after setuid");

    {
        int fd = open("/dev/hwlog_exception", O_RDWR);
        printf("[dw] hwlog_exception        -> %d (%s)\n", fd,
               fd < 0 ? strerror(errno) : "OK");
        if (fd >= 0) close(fd);
    }
    printf("[dw] done\n");
    return 0;
}
