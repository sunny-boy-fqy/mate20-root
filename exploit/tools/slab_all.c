/* Dump every slab cache that could plausibly back an order-3 allocation. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    FILE *f = fopen("/proc/slabinfo", "r");
    if (!f) { perror("slabinfo"); return 1; }
    char line[1024];
    if (!fgets(line, sizeof line, f)) return 1;
    if (!fgets(line, sizeof line, f)) return 1;
    printf("[sa] %-26s %7s %6s %5s %5s %7s\n",
           "name", "objsz", "obj/sl", "pages", "order", "slabs");
    while (fgets(line, sizeof line, f)) {
        char name[64];
        long active, total, objsize;
        int ops, pps;
        if (sscanf(line, "%63s %ld %ld %ld %d %d",
                   name, &active, &total, &objsize, &ops, &pps) != 6)
            continue;
        /* show anything that could be order-3 or larger */
        if (pps < 8) continue;
        int order = 0, pages = 1;
        while (pages < pps) { pages <<= 1; order++; }
        printf("[sa] %-26s %7ld %6d %5d %5d %7ld\n",
               name, objsize, ops, pps, order, total);
    }
    fclose(f);
    return 0;
}
