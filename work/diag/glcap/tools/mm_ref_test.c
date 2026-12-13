/* Does kill(child) + close(/proc/<pid>/mem) actually free an mm_struct?
 *
 * Forks N sleepers, opens each child's /proc/<pid>/mem, then kills+reaps the
 * children and closes the fds, reporting /proc/slabinfo's mm_struct slab count
 * and the sysfs node-partial view at each stage.  This isolates the release
 * semantics from all the grooming logic.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <errno.h>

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
    printf("[rt] %-28s slabs=%ld  partial=%ld objects=%ld\n", tag,
           slabinfo("mm_struct"), sysfs("partial"), sysfs("objects"));
    fflush(stdout);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int n = argc > 1 ? atoi(argv[1]) : 36;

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
    int opened = 0;
    for (int i = 0; i < n; i++) if (fd[i] >= 0) opened++;
    printf("[rt] fds opened: %d of %d (errno sample: %d)\n", opened, n,
           fd[0] < 0 ? errno : 0);
    report("after fork+open");

    for (int i = 0; i < n; i++) kill(pid[i], SIGKILL);
    for (int i = 0; i < n; i++) waitpid(pid[i], NULL, 0);
    report("after kill+reap");

    for (int i = 0; i < n; i++) if (fd[i] >= 0) close(fd[i]);

    /* mm teardown can be deferred (RCU / async work), so sample over time
     * instead of assuming the free is synchronous. */
    for (int t = 0; t < 6; t++) {
        sleep(1);
        report("after close fds (+Ns)");
    }

    printf("[rt] done\n");
    return 0;
}
