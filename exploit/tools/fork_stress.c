/* Control experiment: does a plain fork storm, with NO exploit code at all,
 * reproduce the "Bad page state ... page still charged to cgroup" storm?
 *
 * This exists because reclaim-r27d hit 60 of those dumps while the mm_struct
 * grooming forked its pre/post/seed children, and an unexplained kernel
 * message must never be attributed to the exploit without a control run.
 *
 * Arms (each forks N children that stay alive and touch COW pages):
 *   N=64    modest
 *   N=512   the scale grooming actually uses
 * Each child writes to a private page after fork to force copy-on-write,
 * which is the same path (wp_page_copy) the dumps came from.
 *
 * Usage: fork_stress [max_children]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define BUF_BYTES (512 * 1024)
#define MAX_KIDS 4096

static int g_fd = -1;
static char g_buf[BUF_BYTES];
static pid_t g_kids[MAX_KIDS];
static int g_nkids;

static void slab_line(const char *want)
{
    if (g_fd < 0) {
        g_fd = open("/proc/slabinfo", O_RDONLY | O_CLOEXEC);
        if (g_fd < 0) return;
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
}

static long mem_available_kb(void)
{
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return -1;
    char line[256];
    long kb = -1;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "MemAvailable: %ld kB", &kb) == 1) break;
    }
    fclose(f);
    return kb;
}

static void snapshot(const char *tag)
{
    printf("  [%s] kids=%d memavail=%ldkB\n", tag, g_nkids, mem_available_kb());
    slab_line("mm_struct");
    slab_line("task_struct");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int target = argc > 1 ? atoi(argv[1]) : 512;
    if (target <= 0 || target > MAX_KIDS) target = 512;
    printf("[fs] uid=%d pid=%d target_children=%d\n", getuid(), (int)getpid(), target);
    snapshot("baseline");

    /* One private page shared through fork: writes in the child are COW. */
    char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) { perror("mmap"); return 1; }
    page[0] = 1;

    for (int i = 0; i < target; i++) {
        pid_t p = fork();
        if (p < 0) { printf("  fork %d failed: %s\n", i, strerror(errno)); break; }
        if (p == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
            if (getppid() == 1) _exit(0);
            /* Force COW on both a private anon page and the shared one. */
            page[0] = (char)(i + 2);
            volatile char *own = malloc(8192);
            if (own) { own[0] = 1; own[4096] = 2; }
            for (;;) pause();
        }
        if (g_nkids < MAX_KIDS) g_kids[g_nkids++] = p;
        if ((i + 1) % 64 == 0) {
            char tag[64];
            snprintf(tag, sizeof(tag), "after %d COW forks", i + 1);
            usleep(30000);
            snapshot(tag);
        }
    }
    snapshot("all forked");
    usleep(500000);
    snapshot("settled");

    for (int i = 0; i < g_nkids; i++)
        if (g_kids[i] > 0) kill(g_kids[i], SIGKILL);
    for (int i = 0; i < g_nkids; i++)
        if (g_kids[i] > 0) waitpid(g_kids[i], NULL, 0);
    usleep(300000);
    printf("  [done] all children reaped\n");
    snapshot("after reap");
    return 0;
}
