/* hisi_vip_prio is one of the very few kernel fields that uid 2000 can both
 * WRITE and READ BACK:
 *
 *   write: echo N > /proc/self/hisi_vip_prio   -> set_vip_prio(task, N)
 *                                               -> task->vip_prio = N
 *   read : cat   /proc/self/hisi_vip_prio      -> seq_printf("%u", task->vip_prio)
 *
 * That makes it a candidate "kernel data -> user visible" channel: if anything
 * else can be made to write into task->vip_prio, we can observe the value.
 * This tool just verifies the read/write round trip works at uid 2000, and
 * checks whether OTHER processes' vip_prio is readable.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static long read_uint(const char *path)
{
    char b[64] = {0};
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0) return -1;
    return strtol(b, NULL, 10);
}

static int write_uint(const char *path, long v)
{
    char b[32];
    int n = snprintf(b, sizeof b, "%ld", v);
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -errno;
    ssize_t w = write(fd, b, (size_t)n);
    close(fd);
    return w == n ? 0 : -errno;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) { printf("[vr] setuid failed\n"); return 1; }
    printf("[vr] uid=%d\n", getuid());

    long before = read_uint("/proc/self/hisi_vip_prio");
    printf("[vr] vip_prio before = %ld\n", before);

    int r = write_uint("/proc/self/hisi_vip_prio", 42);
    printf("[vr] write 42 -> %d (%s)\n", r, r ? strerror(-r) : "ok");

    long after = read_uint("/proc/self/hisi_vip_prio");
    printf("[vr] vip_prio after  = %ld %s\n", after,
           after == 42 ? "(ROUND TRIP OK)" : "(MISMATCH)");

    /* can we read another process's value? */
    char path[64];
    snprintf(path, sizeof path, "/proc/1/hisi_vip_prio");
    long p1 = read_uint(path);
    printf("[vr] pid1 vip_prio = %ld (%s)\n", p1,
           p1 < 0 ? "unreadable" : "readable");

    /* and can we WRITE another process's value? */
    int w1 = write_uint(path, 7);
    printf("[vr] write pid1 -> %d (%s)\n", w1, w1 ? strerror(-w1) : "ok");

    printf("[vr] done\n");
    return 0;
}
