/* Same as mm_ref_test, but free MOST objects of each slab instead of one.
 *
 * A full slab takes __slab_free's fast path on its first free and is not linked
 * anywhere.  Only when the original free pointers ("prior") run out does the
 * slab get put on the per-CPU partial list, and only when that list overflows
 * does it reach the node partial list that raises nr_partial.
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
static long sysfs(const char *field)
{
    char p[128];
    snprintf(p, sizeof p, "/sys/kernel/slab/mm_struct/%s", field);
    int fd = open(p, O_RDONLY);
    if (fd < 0) return -1;
    char b[64] = {0};
    ssize_t r = read(fd, b, sizeof b - 1);
    close(fd);
    return r > 0 ? strtol(b, NULL, 10) : -1;
}
static void report(const char *tag)
{
    printf("[r2] %-30s slabs=%ld partial=%ld objects=%ld\n", tag,
           slabinfo("mm_struct"), sysfs("partial"), sysfs("objects"));
    fflush(stdout);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int n = argc > 1 ? atoi(argv[1]) : 72;      /* two slabs' worth */

    report("start");
    pid_t *pid = calloc(n, sizeof(*pid));
    int *fd = calloc(n, sizeof(*fd));
    for (int i = 0; i < n; i++) {
        pid[i] = fork();
        if (pid[i] == 0) { for (;;) pause(); }
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/mem", pid[i]);
        fd[i] = open(p, O_RDONLY);
    }
    report("after fork+open");

    for (int i = 0; i < n; i++) kill(pid[i], SIGKILL);
    for (int i = 0; i < n; i++) waitpid(pid[i], NULL, 0);
    report("after kill+reap");

    /* Close in ascending order: frees objects slab by slab. */
    for (int i = 0; i < n; i++) if (fd[i] >= 0) close(fd[i]);
    report("after close all fds");

    printf("[r2] done\n");
    return 0;
}
