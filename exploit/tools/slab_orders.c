/* List every slab cache with its order, so we can pick an allocator whose
 * object size lands on the same page order as mm_struct (order-3, 32 KiB).
 *
 * Why this matters: after DISCARD the target block returns to the buddy
 * allocator as an order-3 block.  order-0 allocations (AF_UNIX skb, 4 KiB) take
 * pages from the order-0 list and will not split an order-3 block that is
 * sitting on the order-3 list, which is exactly what we observed -- the target
 * page stayed KPF_BUDDY even after 512 datagrams.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[so] uid=%d\n", getuid());

    FILE *f = fopen("/proc/slabinfo", "r");
    if (!f) { perror("/proc/slabinfo"); return 1; }

    char line[1024];
    /* skip two header lines */
    if (!fgets(line, sizeof line, f)) return 1;
    if (!fgets(line, sizeof line, f)) return 1;

    printf("[so] %-24s %6s %6s %6s %6s %6s\n",
           "name", "objsz", "obj/sl", "pages/sl", "order", "slabs");
    while (fgets(line, sizeof line, f)) {
        char name[64];
        long active, total, objsize;
        int objperslab, pagesperslab;
        if (sscanf(line, "%63s %ld %ld %ld %d %d",
                   name, &active, &total, &objsize,
                   &objperslab, &pagesperslab) != 6)
            continue;
        if (objsize < 8192)
            continue;               /* only the interesting orders */
        int order = 0, pages = 1;
        while (pages < pagesperslab) { pages <<= 1; order++; }
        printf("[so] %-24s %6ld %6d %6d %6d %6ld\n",
               name, objsize, objperslab, pagesperslab, order, total);
    }
    fclose(f);
    return 0;
}
