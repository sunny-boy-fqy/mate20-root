/* Does mm_struct slab accounting move at all on this kernel?
 *
 * Prints, after every step:
 *   - the raw /proc/slabinfo line for the requested cache
 *   - how many numeric /proc/<pid> entries exist (real process count)
 *   - how many of our children are actually alive (waitpid WNOHANG report)
 *
 * The point is to separate "fork didn't happen" from "slab counters don't
 * reflect the allocation", because the grooming plan depends on the latter.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define BUF_BYTES (512 * 1024)

static int g_fd = -1;
static char g_buf[BUF_BYTES];
static pid_t g_procs[512];
static int g_nprocs;

/* Print the raw line for `want` from /proc/slabinfo. */
static void raw_line(const char *want)
{
    if (g_fd < 0) {
        g_fd = open("/proc/slabinfo", O_RDONLY | O_CLOEXEC);
        if (g_fd < 0) { printf("    slabinfo open: %s\n", strerror(errno)); return; }
    }
    if (lseek(g_fd, 0, SEEK_SET) < 0) return;
    size_t used = 0;
    for (;;) {
        if (used + 1 >= sizeof(g_buf)) break;
        ssize_t n = read(g_fd, g_buf + used, sizeof(g_buf) - used - 1);
        if (n < 0) { if (errno == EINTR) continue; break; }
        if (n == 0) break;
        used += (size_t)n;
    }
    g_buf[used] = 0;
    char *save = NULL;
    for (char *line = strtok_r(g_buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char name[64];
        if (sscanf(line, "%63s", name) == 1 && strcmp(name, want) == 0) {
            printf("    %s\n", line);
            return;
        }
    }
    printf("    <%s not found>\n", want);
}

static int count_proc_entries(void)
{
    DIR *d = opendir("/proc");
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] >= '0' && e->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n;
}

/* How many of our children are still running? */
static int living_children(void)
{
    int live = 0;
    for (int i = 0; i < g_nprocs; i++) {
        if (g_procs[i] <= 0) continue;
        int st = 0;
        pid_t r = waitpid(g_procs[i], &st, WNOHANG);
        if (r == 0) live++;
        else if (r == g_procs[i]) g_procs[i] = -1;
    }
    return live;
}

static void snapshot(const char *tag)
{
    printf("  [%s] proc_entries=%d our_children_alive=%d\n", tag,
           count_proc_entries(), living_children());
    raw_line("mm_struct");
    raw_line("task_struct");
}

static pid_t fork_sleeper(void)
{
    pid_t p = fork();
    if (p == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (getppid() == 1) _exit(0);
        for (;;) pause();
    }
    return p;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[mm] uid=%d pid=%d ppid=%d\n", getuid(), (int)getpid(), (int)getppid());
    snapshot("baseline");

    /* 64 live children, checking every 16 */
    for (int i = 0; i < 64; i++) {
        pid_t p = fork_sleeper();
        if (p < 0) { printf("  fork %d failed: %s\n", i, strerror(errno)); break; }
        if (g_nprocs < (int)(sizeof(g_procs) / sizeof(g_procs[0])))
            g_procs[g_nprocs++] = p;
        if ((i + 1) % 16 == 0) {
            char tag[64];
            snprintf(tag, sizeof(tag), "after %d live forks", i + 1);
            usleep(50000);
            snapshot(tag);
        }
    }

    /* Now kill 32 of them and see whether the count comes back down. */
    int killed = 0;
    for (int i = 0; i < g_nprocs && killed < 32; i++) {
        if (g_procs[i] > 0) { kill(g_procs[i], SIGKILL); killed++; }
    }
    usleep(200000);
    snapshot("after killing 32");

    /* And kill the rest. */
    for (int i = 0; i < g_nprocs; i++)
        if (g_procs[i] > 0) { kill(g_procs[i], SIGKILL); g_procs[i] = -1; }
    usleep(300000);
    snapshot("after killing all");

    return 0;
}
