/* Report this process's own mm_struct kernel address, so we can check whether
 * the side channel recovered the leaker's mm or somebody else's.
 *
 * /proc/self/stat field 29 is "startstack"... not useful.  The reliable
 * unprivileged source is /proc/self/status's "Vm*" values -- which do not
 * include the address.
 *
 * Kernel gives it away through /proc/self/maps' first entry? No.
 *
 * The practical route: this process can read /proc/self/pagemap and find the
 * physical page backing a known anonymous mapping, but that still does not give
 * the mm address.
 *
 * So instead: dump kpageflags-independent evidence -- print the address of the
 * anonymous pile mapping (which lives in OUR mm), so the caller can compare the
 * recovered mm's page tables against it.  Concretely, if the recovered mm is
 * ours, then (recovered_mm->pgd) must translate pile_addr to the same physical
 * page that /proc/self/pagemap reports for it.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/mman.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[ms] uid=%d\n", getuid());

    /* An anonymous page we own; if the recovered mm were ours, its page tables
     * would map this address. */
    size_t ps = sysconf(_SC_PAGESIZE);
    void *p = mmap(NULL, ps, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 1; }
    *(volatile char *)p = 0x5a;
    printf("[ms] pile-like page at %p\n", p);

    /* Translate it to a PFN via pagemap (kernel exposes PFN to root). */
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) { perror("pagemap"); return 1; }
    uint64_t entry = 0;
    off_t off = ((uintptr_t)p / ps) * sizeof(entry);
    if (pread(fd, &entry, sizeof entry, off) != sizeof entry) {
        perror("pread pagemap");
        return 1;
    }
    printf("[ms] pagemap entry=%#llx present=%d pfn=%#llx\n",
           (unsigned long long)entry, (int)(entry >> 63),
           (unsigned long long)(entry & ((1ull << 55) - 1)));
    close(fd);
    return 0;
}
