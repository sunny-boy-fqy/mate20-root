/* Check whether /proc/kpageflags is readable in the guest and what it says for
 * a page we know is a slab page.  Run as root inside the VM. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[kpf] uid=%d\n", getuid());

    int fd = open("/proc/kpageflags", O_RDONLY);
    if (fd < 0) {
        printf("[kpf] open failed: %s\n", strerror(errno));
        return 1;
    }
    off_t sz = lseek(fd, 0, SEEK_END);
    printf("[kpf] size=%lld bytes -> %lld pages\n",
           (long long)sz, (long long)(sz / 8));

    /* kpagecount is a separate file; check it too */
    int fdc = open("/proc/kpagecount", O_RDONLY);
    printf("[kpf] kpagecount open: %s\n", fdc >= 0 ? "ok" : strerror(errno));
    if (fdc >= 0) close(fdc);

    /* Sample a range of PFNs and report non-zero flag words, so we can see
     * which region of the PFN space actually corresponds to RAM. */
    int nonzero = 0, zero = 0;
    for (unsigned long pfn = 0; pfn < 0x80000 && nonzero < 12; pfn += 0x1000) {
        uint64_t fl = 0;
        ssize_t n = pread(fd, &fl, 8, (off_t)pfn * 8);
        if (n != 8) { printf("[kpf] pfn %#lx read failed\n", pfn); break; }
        if (fl) { printf("[kpf] pfn %#lx flags=%#llx\n", pfn, (unsigned long long)fl); nonzero++; }
        else zero++;
    }
    printf("[kpf] sampled: %d nonzero, %d zero\n", nonzero, zero);

    close(fd);
    return 0;
}
