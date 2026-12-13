/* Minimal, isolated test of the exact release sequence the reclaim uses:
 *   fork child -> open /proc/<pid>/mem -> raise nr_partial with seed slabs
 *   -> kill child -> reap -> close fd
 * and report mm_struct slabs / partial / objects after each step.
 *
 * If "objects" never rises, the mm_struct object is not being freed and every
 * later reclaim step is operating on nothing.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static long si(const char *n)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    if (!f) return -1;
    char l[1024], x[64]; long a, t, r = -1;
    while (fgets(l, sizeof l, f))
        if (sscanf(l, "%63s %ld %ld", x, &a, &t) == 3 && !strcmp(x, n)) { r = t; break; }
    fclose(f);
    return r;
}
static long sx(const char *fld)
{
    char p[128]; snprintf(p, sizeof p, "/sys/kernel/slab/mm_struct/%s", fld);
    int fd = open(p, O_RDONLY); if (fd < 0) return -1;
    char b[64] = {0}; ssize_t r = read(fd, b, sizeof b - 1); close(fd);
    return r > 0 ? strtol(b, NULL, 10) : -1;
}
static void rep(const char *t)
{
    printf("[mr] %-26s slabs=%ld partial=%ld objects=%ld\n",
           t, si("mm_struct"), sx("partial"), sx("objects"));
    fflush(stdout);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    rep("start");

    /* Keep the parent on one CPU so the free path is deterministic. */
    pid_t p = fork();
    if (p == 0) { for (;;) pause(); }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", p);
    int fd = open(path, O_RDONLY);
    printf("[mr] victim pid=%d memfd=%d\n", p, fd);
    rep("after fork+open");

    kill(p, SIGKILL);
    waitpid(p, NULL, 0);
    rep("after kill+reap");

    close(fd);
    rep("after close fd");
    sleep(1);
    rep("after 1s");
    return 0;
}
