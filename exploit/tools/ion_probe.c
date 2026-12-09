/* Find out whether /dev/ion is usable and which minor it needs.
 *
 * ION is a misc device, so its minor is dynamic and only discoverable from
 * /proc/devices (or by brute force over the misc range).  This probe prints
 * /proc/devices and then tests opening candidate nodes, so we can bake the
 * right one into the initramfs.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/sysmacros.h>
#include <sys/stat.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[ion] uid=%d\n", getuid());

    FILE *f = fopen("/proc/devices", "r");
    if (!f) { printf("[ion] no /proc/devices: %s\n", strerror(errno)); return 1; }
    char line[256];
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, "ion") || strstr(line, "misc"))
            printf("[ion] devices: %s", line);
    }
    fclose(f);

    /* Try /dev/ion first, then misc minors. */
    int fd = open("/dev/ion", O_RDONLY);
    if (fd >= 0) { printf("[ion] /dev/ion opened OK\n"); close(fd); return 0; }
    printf("[ion] /dev/ion: %s\n", strerror(errno));

    mknod("/tmp/ionnode", S_IFCHR | 0600, makedev(10, 60));
    for (int minor = 50; minor < 80; minor++) {
        mknod("/tmp/ionnode", S_IFCHR | 0600, makedev(10, minor));
        fd = open("/tmp/ionnode", O_RDONLY);
        if (fd >= 0) {
            printf("[ion] misc minor %d opens OK\n", minor);
            close(fd);
        } else if (errno != ENODEV && errno != ENOENT) {
            printf("[ion] minor %d: %s\n", minor, strerror(errno));
        }
    }
    unlink("/tmp/ionnode");
    return 0;
}
