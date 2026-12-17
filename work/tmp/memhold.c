#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define MIN_TARGET 130000L
#define MAX_TARGET 210000L
#define MAX_HOLD_PAGES 240000L

struct zinfo {
    long free_p;
    long managed;
    char name[16];
};

static int read_zone(struct zinfo *out)
{
    FILE *f = fopen("/proc/zoneinfo", "r");
    if (!f)
        return -1;
    char line[256];
    int in_zone = 0, pop = 0, bad = 0;
    struct zinfo cur;
    memset(&cur, 0, sizeof(cur));
    cur.free_p = -1;
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (!strncmp(p, "Node ", 5)) {
            if (in_zone && cur.managed > 0) {
                pop++;
                if (strcmp(cur.name, "DMA") != 0)
                    bad = 1;
                *out = cur;
            }
            memset(&cur, 0, sizeof(cur));
            cur.free_p = -1;
            char *z = strstr(p, "zone");
            if (z && sscanf(z + 4, " %15s", cur.name) != 1)
                cur.name[0] = 0;
            in_zone = 1;
            continue;
        }
        if (!in_zone)
            continue;
        if (!strncmp(p, "pages free", 10)) {
            sscanf(p + 10, "%ld", &cur.free_p);
        } else if (!strncmp(p, "managed", 7)) {
            sscanf(p + 7, "%ld", &cur.managed);
        }
    }
    if (in_zone && cur.managed > 0) {
        pop++;
        if (strcmp(cur.name, "DMA") != 0)
            bad = 1;
        *out = cur;
    }
    fclose(f);
    if (pop != 1 || bad || out->free_p < 0 || out->managed <= 0)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    long target = argc > 1 ? atol(argv[1]) : 160000;
    if (target < MIN_TARGET || target > MAX_TARGET) {
        printf("MEMHOLD FAIL invalid target=%ld (allowed %ld..%ld)\n",
               target, MIN_TARGET, MAX_TARGET);
        fflush(stdout);
        return 2;
    }
    struct zinfo z;
    if (read_zone(&z) != 0) {
        printf("MEMHOLD FAIL zoneinfo parse (need unique populated DMA)\n");
        fflush(stdout);
        return 2;
    }
    long held = 0;
    for (int iter = 0; iter < 200000; iter++) {
        if (read_zone(&z) != 0) {
            printf("MEMHOLD FAIL zoneinfo parse loop\n");
            fflush(stdout);
            return 2;
        }
        if (z.free_p <= target)
            break;
        long diff = z.free_p - target;
        long pages = diff > 4096 ? 4096 : diff;
        if (pages < 16)
            pages = 16;
        if (held + pages > MAX_HOLD_PAGES) {
            printf("MEMHOLD FAIL held cap exceeded: free=%ld target=%ld "
                   "held=%ld cap=%ld\n", z.free_p, target, held,
                   MAX_HOLD_PAGES);
            fflush(stdout);
            return 2;
        }
        size_t len = (size_t)pages * 4096;
        volatile unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            printf("MEMHOLD FAIL mmap errno=%d\n", errno);
            fflush(stdout);
            return 2;
        }
        for (long i = 0; i < pages; i++)
            p[(size_t)i * 4096] = (unsigned char)(iter + i);
        held += pages;
    }
    if (read_zone(&z) != 0 || z.free_p > target) {
        printf("MEMHOLD FAIL target not reached free=%ld target=%ld held=%ld\n",
               z.free_p, target, held);
        fflush(stdout);
        return 2;
    }
    printf("MEMHOLD pid=%d free=%ld target=%ld held=%ld zone=DMA\n",
           (int)getpid(), z.free_p, target, held);
    fflush(stdout);
    for (;;)
        pause();
}
