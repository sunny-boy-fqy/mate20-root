/* Full read-class sweep over /dev/hisi_perf_ctrl at uid 2000 (O_RDONLY).
 *
 * The node registers as 0644, so uid 2000 can read it.  Command numbers follow
 * kernel/include/linux/perf_ctrl.h's enum exactly (GET_SCHED_STAT=1 ...
 * SET_TASK_L3C_PART=37).  The dispatcher never checks ioctl direction, so
 * O_RDONLY opens still reach the handlers.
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

static const char *names[] = {
    "", "GET_SCHED_STAT", "SET_TASK_UTIL", "GET_IPA_STAT", "GET_DDR_FLUX",
    "GET_RELATED_TID", "GET_DEV_FREQ", "GET_THERMAL_CDEV_POWER",
    "SET_FRAME_RATE", "SET_FRAME_MARGIN", "SET_FRAME_STATUS",
    "SET_TASK_RTG", "SET_RTG_CPUS", "SET_RTG_FREQ",
    "SET_RTG_FREQ_UPDATE_INTERVAL", "SET_RTG_UTIL_INVALID_INTERVAL",
    "GET_GPU_FENCE", "INIT_RENDER_PID", "GET_RENDER_RT", "STOP_RENDER_RT",
    "GET_RENDER_HT", "DESTROY_RENDER_RT", "SET_RTG_LOAD_MODE",
    "SET_RTG_ED_PARAMS", "GET_DEV_CAP", "SET_VIP_PRIO",
    "SET_FAVOR_SMALL_CAP", "SET_TASK_RTG_MIN_FREQ", "SET_TASK_MIN_UTIL",
    "GET_GPU_BUFFER_SIZE", "SET_LB_POLICY", "RESET_LB_POLICY",
    "GET_LB_LITE_INFO", "ENABLE_GPU_LB", "GET_CPU_BUSY_TIME",
    "SET_TASK_MAX_UTIL", "GET_TASK_YIELD_TIME", "SET_TASK_L3C_PART",
};

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char p[64];
    snprintf(p, sizeof p, "/dev/mc_110");
    unlink(p);
    mknod(p, S_IFCHR | 0666, makedev(10, 110));

    if (setgid(2000) || setuid(2000)) { printf("[pr2] setuid failed\n"); return 1; }
    printf("[pr2] uid=%d\n", getuid());

    int fd = open(p, O_RDONLY);
    printf("[pr2] O_RDONLY -> %d (%s)\n", fd, fd < 0 ? strerror(errno) : "OK");
    if (fd < 0) return 1;

    for (int nr = 1; nr < 38; nr++) {
        unsigned long cmd = _IOC(_IOC_NONE, 'x', nr, 8);
        unsigned long buf[8];
        memset(buf, 0xcc, sizeof buf);
        errno = 0;
        long r = ioctl(fd, cmd, buf);
        int nz = 0;
        for (int i = 0; i < 4; i++) if (buf[i]) nz++;
        printf("[pr2] %-28s -> %ld errno=%d(%s) out=", names[nr], r, errno,
               errno ? strerror(errno) : "ok");
        for (int i = 0; i < 3 && i < nz; i++) printf("%016lx ", buf[i]);
        printf("\n");
        fflush(stdout);
    }
    close(fd);
    printf("[pr2] done\n");
    return 0;
}
