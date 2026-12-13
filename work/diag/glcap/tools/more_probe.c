/* Re-audit other candidate address-leak interfaces, now that dumpable is fixed.
 *
 * Round 38 showed that "EACCES" can be a self-inflicted artifact.  So this time
 * we restore dumpable FIRST, then look for anything that leaks a physical or
 * kernel address: numa_maps, smaps, pagemap variants, kpage* , and the
 * per-process files that print numeric fields.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

static void show(const char *path, int maxbytes)
{
    int fd = open(path, O_RDONLY);
    printf("[mp] === %s (fd=%d %s)\n", path, fd,
           fd < 0 ? strerror(errno) : "OK");
    if (fd < 0) return;
    char b[4096];
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0) { printf("[mp]     read -> %zd (%s)\n", n, strerror(errno)); return; }
    if (n > maxbytes) n = maxbytes;
    b[n] = 0;
    printf("[mp]     %s\n", b);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) { printf("[mp] setuid failed\n"); return 1; }
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    printf("[mp] uid=%d dumpable restored\n", getuid());

    show("/proc/self/numa_maps", 600);
    show("/proc/self/smaps_rollup", 400);
    show("/proc/self/smaps", 300);
    show("/proc/self/stat", 300);
    show("/proc/self/status", 300);
    show("/proc/self/sched", 300);
    show("/proc/self/statm", 200);
    show("/proc/self/wchan", 100);
    show("/proc/self/personality", 100);
    show("/proc/self/attr/current", 200);
    show("/proc/self/setgroups", 100);
    printf("[mp] done\n");
    return 0;
}
