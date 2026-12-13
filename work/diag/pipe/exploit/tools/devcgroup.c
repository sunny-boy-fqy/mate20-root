/* Why does a 0666 misc node refuse uid 2000?
 *
 * /dev/hwlog_exception (0666) opens fine at uid 2000, but a freshly created
 * 0666 /dev/hisi_perf_ctrl returns EACCES.  The difference must be a device
 * cgroup (BPF) whitelist.  Confirm it: print the cgroup path and try opening
 * both devices with O_RDONLY and O_RDWR.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void try(const char *path, int flags, const char *what)
{
    int fd = open(path, flags);
    printf("[dc] %-22s %-10s -> %d (%s)\n", path, what, fd,
           fd < 0 ? strerror(errno) : "OK");
    if (fd >= 0) close(fd);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) { printf("[dc] setuid failed\n"); return 1; }
    printf("[dc] uid=%d\n", getuid());

    FILE *f = fopen("/proc/self/cgroup", "r");
    if (f) { char l[256]; while (fgets(l, sizeof l, f)) printf("[dc] cgroup: %s", l); fclose(f); }

    try("/dev/hwlog_exception", O_RDWR, "O_RDWR");
    try("/dev/hwlog_exception", O_RDONLY, "O_RDONLY");
    try("/dev/hisi_perf_ctrl", O_RDWR, "O_RDWR");
    try("/dev/hisi_perf_ctrl", O_RDONLY, "O_RDONLY");
    printf("[dc] done\n");
    return 0;
}
