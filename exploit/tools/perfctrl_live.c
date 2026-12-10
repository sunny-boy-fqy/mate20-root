/* Exercise the real /dev/hisi_perf_ctrl ioctl surface at uid 2000.
 *
 * Round 47 found drivers/hisi/perf_ctrl/perf_ctrl.c registers a misc device
 * with NO permission checks.  /proc/misc confirms it IS registered (minor 110)
 * even though no node was created in this initramfs (no devtmpfs).  So we can
 * mknod it as root, drop to uid 2000, and test what an unprivileged user gets.
 *
 * PERF_CTRL_MAGIC is 'x' (kernel/include/linux/perf_ctrl.h).  The dispatcher
 * only validates _IOC_NR and _IOC_TYPE -- it never checks ioctl direction, so a
 * plain _IOC(_IOC_NONE,'x',nr,8) reaches every handler.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define MAJ 10
#define MINOR 110

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);

    /* create the node as root (the real device would ship with it) */
    char path[64];
    snprintf(path, sizeof path, "/dev/hisi_perf_ctrl");
    unlink(path);
    if (mknod(path, S_IFCHR | 0666, makedev(MAJ, MINOR)) != 0)
        printf("[pl] mknod: %s\n", strerror(errno));
    else
        printf("[pl] created %s\n", path);

    if (setgid(2000) || setuid(2000)) { printf("[pl] setuid failed\n"); return 1; }
    printf("[pl] uid=%d\n", getuid());

    int fd = open(path, O_RDWR);
    printf("[pl] open(O_RDWR) = %d (%s)\n", fd, fd < 0 ? strerror(errno) : "OK");
    if (fd < 0) return 1;

    const char *names[] = {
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
    int nnames = (int)(sizeof names / sizeof *names);

    for (int nr = 1; nr <= nnames; nr++) {
        unsigned long cmd = _IOC(_IOC_NONE, 'x', nr, 8);
        unsigned long buf[8];
        memset(buf, 0xcc, sizeof buf);
        errno = 0;
        long r = ioctl(fd, cmd, buf);
        printf("[pl] nr=%-2d %-28s -> %ld errno=%d (%s)",
               nr, nr < nnames ? names[nr] : "?", r, errno, strerror(errno));
        int nonzero = 0;
        for (int i = 0; i < 4; i++) if (buf[i]) nonzero++;
        printf("  out=");
        for (int i = 0; i < 3 && i < nonzero; i++) printf("%016lx ", buf[i]);
        printf("\n");
        fflush(stdout);
    }
    close(fd);
    printf("[pl] done\n");
    return 0;
}
