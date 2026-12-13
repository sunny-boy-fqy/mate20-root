/* What can an unprivileged process read on this kernel?
 *
 * The exploit needs at least one kernel address before it can build a fake
 * rt_mutex, because waiter->lock must name real kernel memory. Rather than
 * assume a leak exists, enumerate the usual surfaces from the target uid
 * (Android's "shell", 2000) and report exactly which ones still yield a
 * pointer.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static void show(const char *path, int maxlines)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("  %-36s OPEN FAILED (%s)\n", path, strerror(errno));
        return;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) {
        printf("  %-36s empty/denied\n", path);
        return;
    }
    buf[n] = 0;
    printf("  %-36s :\n", path);
    char *sv = NULL;
    int i = 0;
    for (char *ln = strtok_r(buf, "\n", &sv); ln && i < maxlines;
         ln = strtok_r(NULL, "\n", &sv), i++)
        printf("      %s\n", ln);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[lk] starting as uid=%d euid=%d\n", getuid(), geteuid());

    /* On the device the exploit runs from an app/shell context, not as PID 1.
     * Everything below must therefore be measured at uid 2000. */
    if (getenv("DROP") || 1) {
        if (setgid(2000) != 0 || setuid(2000) != 0)
            printf("[lk] WARNING: could not drop privileges (%s)\n",
                   strerror(errno));
        printf("[lk] now uid=%d euid=%d\n", getuid(), geteuid());
    }

    show("/proc/sys/kernel/kptr_restrict", 1);
    show("/proc/sys/kernel/dmesg_restrict", 1);
    show("/proc/sys/kernel/perf_event_paranoid", 1);
    show("/proc/sys/kernel/unprivileged_bpf_disabled", 1);

    printf("\n[lk] --- address-bearing surfaces ---\n");
    show("/proc/self/stat", 1);
    show("/proc/self/wchan", 1);
    show("/proc/self/stack", 8);
    show("/proc/self/syscall", 1);
    show("/proc/timer_list", 4);
    show("/proc/sched_debug", 4);
    show("/proc/slabinfo", 3);
    show("/proc/kallsyms", 3);
    show("/sys/kernel/notes", 2);
    show("/proc/modules", 2);
    show("/proc/vmallocinfo", 3);
    show("/proc/iomem", 4);

    printf("\n[lk] done\n");
    return 0;
}
