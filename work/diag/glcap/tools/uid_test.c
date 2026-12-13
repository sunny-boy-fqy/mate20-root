/* Which primitives survive at uid 2000 (the real threat model)?
 *
 * Everything measured so far ran as uid 0 because qemu-init execve()s the probe
 * as PID 1.  On the device the attacker is uid 2000, so any primitive that needs
 * root is useless for the real exploit.  Check each one explicitly.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static void probe(const char *path, const char *what)
{
    int fd = open(path, O_RDONLY);
    printf("[ut] %-28s %-6s fd=%d %s\n", path, what, fd,
           fd < 0 ? strerror(errno) : "OK");
    if (fd >= 0) close(fd);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[ut] uid before = %d\n", getuid());
    if (setgid(2000) || setuid(2000)) { printf("[ut] setuid failed\n"); return 1; }
    printf("[ut] uid after  = %d\n", getuid());

    probe("/dev/kmsg", "");
    probe("/proc/self/pagemap", "");
    probe("/proc/kallsyms", "");
    probe("/proc/self/stack", "");
    probe("/proc/slabinfo", "");
    probe("/proc/sys/kernel/panic_on_oops", "");
    probe("/sys/kernel/slab/mm_struct/shrink", "");

    /* the carrier device */
    FILE *f = fopen("/proc/misc", "r");
    int minor = -1;
    if (f) { char l[256]; while (fgets(l, sizeof l, f))
             if (strstr(l, "hwlog_exception")) sscanf(l, "%d", &minor); fclose(f); }
    printf("[ut] hwlog_exception minor=%d\n", minor);
    if (minor >= 0) {
        /* The initramfs already ships /dev/hwlog_exception with mode 0666, so
         * open it directly -- mknod would need CAP_MKNOD which uid 2000 lacks. */
        int fd = open("/dev/hwlog_exception", O_RDWR);
        printf("[ut] %-28s        fd=%d %s\n", "/dev/hwlog_exception", fd,
               fd < 0 ? strerror(errno) : "OK");
        if (fd >= 0) {
            /* can we actually issue the carrier ioctl? */
            unsigned char buf[64] = {0};
            long r = ioctl(fd, 0xad01, buf);
            printf("[ut]   ioctl(0xad01) -> %ld (%s)\n", r, strerror(errno));
            close(fd);
        }
    }

    /* can we still write the sysctl? */
    int w = open("/proc/sys/kernel/panic_on_oops", O_WRONLY);
    printf("[ut] panic_on_oops writable as uid2000: %s\n",
           w >= 0 ? "YES" : strerror(errno));
    if (w >= 0) close(w);

    /* pagemap PFN visibility (the <<55 mask tells us if it is real) */
    void *p = (void *)0x10000000;
    printf("[ut] done\n");
    return 0;
}
