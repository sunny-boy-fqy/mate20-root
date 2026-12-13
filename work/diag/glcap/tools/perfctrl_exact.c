/* Test the perf_ctrl handlers with the EXACT ioctl encodings from
 * kernel/include/linux/perf_ctrl.h.  The dispatcher gates on _IOC_TYPE/_IOC_NR
 * but matches the switch on the full cmd value, so the direction and size bits
 * must match the case constants exactly.
 *
 * GET_DEV_CAP  = _IOR('x', 24, unsigned long)   -> 8
 * SET_VIP_PRIO = _IOW('x', 25, struct task_config) -> 8
 * GET_SCHED_STAT = _IOR('x', 1, struct sched_stat) -> 24
 * GET_GPU_BUFFER_SIZE = _IOR('x', 29, unsigned int) -> 4
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define CMD(dir, nr, size) _IOC(dir, 'x', nr, size)

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char p[64];
    snprintf(p, sizeof p, "/dev/mc_110");
    unlink(p);
    mknod(p, S_IFCHR | 0666, makedev(10, 110));

    if (setgid(2000) || setuid(2000)) { printf("[px] setuid failed\n"); return 1; }
    printf("[px] uid=%d\n", getuid());

    int fd = open(p, O_RDWR);
    if (fd < 0) { printf("[px] O_RDWR -> %s\n", strerror(errno)); fd = open(p, O_RDONLY); }
    printf("[px] fd=%d\n", fd);
    if (fd < 0) return 1;

    struct { const char *name; unsigned long cmd; unsigned long buf[8]; } tests[] = {
        { "GET_DEV_CAP",        CMD(2, 24, 8), {0,0,0,0,0,0,0,0} },
        { "SET_VIP_PRIO",       CMD(1, 25, 8), {1, 42, 0,0,0,0,0,0} },
        { "GET_SCHED_STAT",     CMD(2, 1, 24), {0,0,0,0,0,0,0,0} },
        { "GET_GPU_BUFFER_SIZE",CMD(2, 29, 4), {0,0,0,0,0,0,0,0} },
    };
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        unsigned long buf[8];
        memset(buf, 0xcc, sizeof buf);

        memcpy(buf, tests[i].buf, sizeof buf);
        errno = 0;
        long r = ioctl(fd, tests[i].cmd, buf);
        printf("[px] %-22s cmd=%#lx -> %ld errno=%d(%s) out=", tests[i].name,
               tests[i].cmd, r, errno, errno ? strerror(errno) : "ok");
        for (int k = 0; k < 4; k++) printf("%016lx ", buf[k]);
        printf("\n");
        fflush(stdout);
    }
    close(fd);
    printf("[px] done\n");
    return 0;
}
