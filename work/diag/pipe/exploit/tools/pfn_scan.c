/* Empirically determine how a kernel virtual address maps to a PFN.
 *
 * Everything downstream (kpageflags checks, the reclaim verification) depends on
 * that mapping, and it cannot be assumed: arm64 computes
 *     virt = (phys - PHYS_OFFSET) | PAGE_OFFSET
 * so phys = virt - PAGE_OFFSET + PHYS_OFFSET, and PHYS_OFFSET need not be zero.
 *
 * Instead of guessing, scan /proc/kpageflags for the PFN ranges that are
 * actually slab pages, and compare against candidate PHYS_OFFSET values derived
 * from a linear address we know belongs to a slab (the leaked mm).
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define KPF_SLAB_BIT 7
#define MAX_PFN 0x80000ul          /* 2 GiB / 4 KiB */

static int kfd = -1;

static unsigned long flags_at(unsigned long pfn)
{
    unsigned long v = 0;
    if (pread(kfd, &v, sizeof v, (off_t)pfn * sizeof v) != (ssize_t)sizeof v)
        return 0;
    return v;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[ps] uid=%d argc=%d\n", getuid(), argc);

    kfd = open("/proc/kpageflags", O_RDONLY);
    if (kfd < 0) { perror("/proc/kpageflags"); return 1; }

    /* Summarise slab occupancy in 1 MiB buckets so clustering is visible. */
    unsigned long bucket_pages = 256;      /* 256 * 4 KiB = 1 MiB */
    unsigned long nbuckets = MAX_PFN / bucket_pages;
    unsigned short *counts = calloc(nbuckets, sizeof(*counts));
    if (!counts) return 1;

    unsigned long total_slab = 0;
    for (unsigned long pfn = 0; pfn < MAX_PFN; pfn++) {
        if ((flags_at(pfn) >> KPF_SLAB_BIT) & 1) {
            counts[pfn / bucket_pages]++;
            total_slab++;
        }
    }
    printf("[ps] total slab pages in RAM: %lu\n", total_slab);

    printf("[ps] buckets with slab pages (1 MiB each, showing >=8):\n");
    int shown = 0;
    for (unsigned long b = 0; b < nbuckets; b++) {
        if (counts[b] >= 8) {
            printf("[ps]   pfn %#lx..%#lx  (%lu MiB)  slabpages=%u\n",
                   b * bucket_pages, (b + 1) * bucket_pages - 1,
                   b * bucket_pages / 256, counts[b]);
            shown++;
        }
    }
    if (!shown)
        printf("[ps]   none (unexpected: mm_struct slabs must exist)\n");

    /* If a linear address was supplied, show what each candidate PHYS_OFFSET
     * would make it. */
    if (argc >= 3) {
        unsigned long long va = strtoull(argv[1], NULL, 0);
        unsigned long long base = strtoull(argv[2], NULL, 0);
        printf("[ps] va=%#llx base=%#llx\n", va, base);
        unsigned long long off = va - base;
        unsigned long long cands[] = {0, 0x40000000ull, 0x80000000ull};
        for (unsigned i = 0; i < sizeof cands / sizeof cands[0]; i++) {
            unsigned long long pfn = (off + cands[i]) >> 12;
            if (pfn >= MAX_PFN) {
                printf("[ps]   PHYS_OFFSET=%#llx -> pfn %#llx (beyond RAM)\n",
                       cands[i], pfn);
                continue;
            }
            printf("[ps]   PHYS_OFFSET=%#llx -> pfn %#llx flags=%#lx slab=%s\n",
                   cands[i], pfn, flags_at(pfn),
                   ((flags_at(pfn) >> KPF_SLAB_BIT) & 1) ? "YES" : "no");
        }
    }
    close(kfd);
    free(counts);
    return 0;
}
