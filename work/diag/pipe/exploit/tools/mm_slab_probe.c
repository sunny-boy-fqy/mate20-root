/* Minimal experiment: does a killed child's mm_struct stay allocated?
 *
 * Three arms, run back to back in one boot so the baseline is identical:
 *   A  fork child, keep it alive in pause()          -> mm_struct pinned by task
 *   B  fork child, open /proc/pid/mem, kill child    -> only the fd can pin it
 *   C  fork child, kill child, no fd                 -> nothing pins it
 *
 * Prints mm_struct slab totals from /proc/slabinfo after every step, so the
 * difference between the arms is the whole answer.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define BUF_BYTES (256 * 1024)

static int g_fd = -1;
static char g_buf[BUF_BYTES];

struct cache_row {
    long active, total, size, objs, pages, slabs;
};

static int read_cache(const char *want, struct cache_row *out)
{
    if (g_fd < 0) {
        g_fd = open("/proc/slabinfo", O_RDONLY | O_CLOEXEC);
        if (g_fd < 0)
            return -1;
    }
    if (lseek(g_fd, 0, SEEK_SET) < 0)
        return -1;
    size_t used = 0;
    for (;;) {
        if (used + 1 >= sizeof(g_buf)) { errno = EOVERFLOW; return -1; }
        ssize_t n = read(g_fd, g_buf + used, sizeof(g_buf) - used - 1);
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        if (n == 0) break;
        used += (size_t)n;
    }
    g_buf[used] = 0;

    char *save = NULL;
    for (char *line = strtok_r(g_buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char name[64];
        struct cache_row row = {0};
        if (sscanf(line, "%63s %ld %ld %ld %ld %ld", name, &row.active,
                   &row.total, &row.size, &row.objs, &row.pages) != 6)
            continue;
        if (strcmp(name, want) != 0)
            continue;
        char *sd = strstr(line, ": slabdata ");
        if (!sd || sscanf(sd, ": slabdata %ld", &row.slabs) != 1) {
            errno = EPROTO;
            return -1;
        }
        *out = row;
        return 0;
    }
    errno = ENOENT;
    return -1;
}

static long slabs_of(const char *name)
{
    struct cache_row row;
    return read_cache(name, &row) == 0 ? row.slabs : -1;
}

static void report(const char *tag, const char *cache)
{
    struct cache_row r;
    if (read_cache(cache, &r) < 0) {
        printf("  %-28s <%s>: %s\n", tag, cache, strerror(errno));
        return;
    }
    printf("  %-28s %-14s active=%-6ld total=%-6ld objs/slab=%-4ld slabs=%ld\n",
           tag, cache, r.active, r.total, r.objs, r.slabs);
}

static pid_t fork_sleeper(void)
{
    pid_t p = fork();
    if (p == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (getppid() == 1)
            _exit(0);
        for (;;)
            pause();
    }
    return p;
}

static pid_t fork_memfd_sleeper(int *out_fd)
{
    pid_t p = fork_sleeper();
    if (p <= 0) { *out_fd = -1; return p; }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", (int)p);
    *out_fd = open(path, O_RDONLY | O_CLOEXEC);
    return p;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[ms] uid=%d pid=%d\n", getuid(), (int)getpid());
    report("baseline", "mm_struct");

    /* ---- arm A: 8 children kept alive ---- */
    pid_t a[8]; int afd[8];
    for (int i = 0; i < 8; i++) { a[i] = fork_sleeper(); afd[i] = -1; }
    printf("[ms] A: forked 8 LIVE children\n");
    report("A after 8 live forks", "mm_struct");

    /* ---- arm B: 8 children with mem fd, then killed ---- */
    pid_t b[8]; int bfd[8];
    for (int i = 0; i < 8; i++) { b[i] = fork_memfd_sleeper(&bfd[i]); }
    printf("[ms] B: forked 8 children with mem fd (fd[0]=%d)\n", bfd[0]);
    report("B after 8 forks+memfd", "mm_struct");
    for (int i = 0; i < 8; i++) {
        if (b[i] > 0) { kill(b[i], SIGKILL); waitpid(b[i], NULL, 0); }
    }
    usleep(200000);
    printf("[ms] B: killed all 8, fds still open\n");
    report("B after kill (fds held)", "mm_struct");

    /* ---- arm C: 8 plain children, killed at once ---- */
    pid_t c[8];
    for (int i = 0; i < 8; i++) c[i] = fork_sleeper();
    printf("[ms] C: forked 8 plain children\n");
    report("C after 8 plain forks", "mm_struct");
    for (int i = 0; i < 8; i++)
        if (c[i] > 0) { kill(c[i], SIGKILL); waitpid(c[i], NULL, 0); }
    usleep(200000);
    printf("[ms] C: killed all 8, no fd\n");
    report("C after kill (no fd)", "mm_struct");

    /* ---- release everything ---- */
    for (int i = 0; i < 8; i++) {
        if (afd[i] >= 0) close(afd[i]);
        if (bfd[i] >= 0) close(bfd[i]);
        if (a[i] > 0) kill(a[i], SIGKILL);
    }
    for (int i = 0; i < 8; i++)
        if (a[i] > 0) waitpid(a[i], NULL, 0);
    usleep(200000);
    printf("[ms] everything released\n");
    report("final", "mm_struct");

    return 0;
}
