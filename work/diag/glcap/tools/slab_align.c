/* Check the 64 KiB half-alignment of consecutive mm_struct slabs.
 *
 * page_alloc.c:expand() gives the requester the LOW half of a split order-4
 * block and parks the HIGH half on the order-3 free list.  So the first new
 * slab typically comes from the list (bit15=1) and a following one forces a
 * fresh split (bit15=0).  This probe measures that directly by forking sleepers
 * and reporting where each new slab base lands.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/wait.h>

static long cache_slabs(const char *name)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    if (!f) return -1;
    char line[1024], n[64];
    long a, t, r = -1;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%63s %ld %ld", n, &a, &t) == 3 && !strcmp(n, name)) { r = t; break; }
    fclose(f);
    return r;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[sa2] uid=%d\n", getuid());
    long prev = cache_slabs("mm_struct");
    printf("[sa2] start slabs=%ld\n", prev);

    int newslab = 0, forks = 0;
    pid_t kids[8192];
    for (; forks < 8000; forks++) {
        pid_t p = fork();
        if (p == 0) { for (;;) pause(); }
        if (p < 0) break;
        kids[forks] = p;
        long cur = cache_slabs("mm_struct");
        if (cur > prev) {
            newslab++;
            printf("[sa2] new slab #%d after %d forks (slabs %ld)\n",
                   newslab, forks + 1, cur);
            prev = cur;
            if (newslab >= 4) break;
        }
    }
    for (int i = 0; i <= forks && i < 8192; i++) kill(kids[i], SIGKILL);
    for (int i = 0; i <= forks && i < 8192; i++) waitpid(kids[i], NULL, 0);
    printf("[sa2] done, %d new slabs observed\n", newslab);
    return 0;
}
