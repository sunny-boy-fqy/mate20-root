/* Can we obtain an order-4 (64 KiB) physically contiguous allocation, and can
 * we learn its physical address?
 *
 * The reclaim needs a 64 KiB unit: after the target 32 KiB slab is discarded it
 * merges with its buddy into an order-4 block, and whoever holds that whole
 * block can plant a fake waiter in every 32 KiB slot.
 *
 * Candidates on this kernel (no ION device, no order-4 slab cache):
 *   - mmap + MAP_POPULATE, then translate via /proc/self/pagemap
 *   - alloc_pages through a driver we do not have
 * So: check whether pagemap exposes PFNs (root) and whether large anonymous
 * mappings come out physically contiguous.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE 4096ul

static uint64_t pagemap_entry(int fd, void *p)
{
    uint64_t e = 0;
    off_t off = ((uintptr_t)p / PAGE) * sizeof(e);
    if (pread(fd, &e, sizeof e, off) != (ssize_t)sizeof e)
        return 0;
    return e;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const size_t len = 64 * 1024;
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 1; }
    memset(p, 0x5a, len);
    printf("[o4] mapped %zu bytes at %p\n", len, p);

    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) { perror("pagemap"); return 1; }

    uint64_t prev = 0;
    int present = 0, contiguous = 1;
    for (size_t i = 0; i < len; i += PAGE) {
        uint64_t e = pagemap_entry(fd, (char *)p + i);
        int pres = (int)(e >> 63);
        uint64_t pfn = e & ((1ull << 55) - 1);
        if (pres) present++;
        if (i == 0) printf("[o4] page0 pfn=%#llx present=%d\n",
                           (unsigned long long)pfn, pres);
        else if (pfn != prev + 1) contiguous = 0;
        prev = pfn;
    }
    printf("[o4] pages present=%d/%zu contiguous=%d\n",
           present, len / PAGE, contiguous);
    close(fd);
    return 0;
}
