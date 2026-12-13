/* Baseline sanity: fork N sleepers WITHOUT opening /proc/<pid>/mem, then kill
 * and reap them.  If the slab count does not return to baseline even here, then
 * something other than the fd is pinning the mm (or slabinfo is simply not the
 * counter I think it is) and every conclusion drawn from it needs re-checking.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static long slabinfo(const char *name)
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
static void report(const char *tag)
{
    printf("[r3] %-28s slabs=%ld\n", tag, slabinfo("mm_struct"));
    fflush(stdout);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int n = argc > 1 ? atoi(argv[1]) : 36;
    report("start");

    pid_t *pid = calloc(n, sizeof(*pid));
    for (int i = 0; i < n; i++) {
        pid[i] = fork();
        if (pid[i] == 0) { for (;;) pause(); }
    }
    report("after fork (no fds)");

    for (int i = 0; i < n; i++) kill(pid[i], SIGKILL);
    for (int i = 0; i < n; i++) waitpid(pid[i], NULL, 0);
    report("after kill+reap");
    sleep(2);
    report("after 2s");
    printf("[r3] done\n");
    return 0;
}
