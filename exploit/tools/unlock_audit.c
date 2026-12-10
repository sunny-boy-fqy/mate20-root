/* After prctl(PR_SET_DUMPABLE,1) at uid 2000, which interfaces come back?
 *
 * Round 34-37 concluded "no read channel at all at uid 2000", but that was
 * measured AFTER setuid() had already set mm->dumpable = SUID_DUMP_DISABLE.
 * __ptrace_may_access() rejects on that, which is what made /proc/self/stack
 * and /proc/self/pagemap fail.  This tool re-audits the whole surface with
 * dumpable restored, so the conclusion is measured under the right conditions.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

static void probe_ro(const char *p)
{
    int fd = open(p, O_RDONLY);
    printf("[ua] %-34s %s\n", p, fd < 0 ? strerror(errno) : "READABLE");
    if (fd >= 0) close(fd);
}
static void probe_wo(const char *p)
{
    int fd = open(p, O_WRONLY);
    printf("[ua] %-34s %s\n", p, fd < 0 ? strerror(errno) : "WRITABLE");
    if (fd >= 0) close(fd);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) { printf("[ua] setuid failed\n"); return 1; }
    if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) {
        printf("[ua] prctl failed: %s\n", strerror(errno));
        return 1;
    }
    printf("[ua] uid=%d, dumpable restored\n", getuid());

    probe_ro("/proc/self/pagemap");
    probe_ro("/proc/self/stack");
    probe_ro("/proc/self/syscall");
    probe_ro("/proc/self/maps");
    probe_ro("/proc/self/mem");
    probe_ro("/proc/slabinfo");
    probe_ro("/proc/kpageflags");
    probe_ro("/proc/kpagecount");
    probe_ro("/proc/kallsyms");
    probe_ro("/dev/kmsg");
    probe_wo("/proc/sys/kernel/panic_on_oops");
    probe_wo("/proc/sys/kernel/dmesg_restrict");
    probe_wo("/proc/sys/kernel/kptr_restrict");

    /* does /proc/self/mem allow reading our own kernel addresses? no, but test
     * whether self-mem is usable at all (it is the ptrace-gated one) */
    int fd = open("/proc/self/mem", O_RDWR);
    if (fd >= 0) {
        unsigned char b[8];
        ssize_t n = pread(fd, b, sizeof b, (off_t)(uintptr_t)&main);
        printf("[ua] /proc/self/mem pread(text) -> %zd %s\n", n,
               n < 0 ? strerror(errno) : "ok");
        close(fd);
    }
    printf("[ua] done\n");
    return 0;
}
