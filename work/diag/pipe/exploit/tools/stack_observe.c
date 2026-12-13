/* Observe T's kernel stack WITHOUT crashing.
 *
 * Previous rounds judged success by "did it crash, and where", and every such
 * signal turned out to be reproducible with no stamp at all.  This tool uses a
 * different, non-destructive observation: keep T alive and read back what the
 * kernel thinks of it.
 *
 * With kptr_restrict=0 (confirmed on this build) /proc/<tid>/stack is readable
 * for our own process, and it prints the *saved kernel stack frames* -- so we
 * can see the function T is parked in and whether the walk changed anything,
 * instead of inferring from a fault address.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef SCHED_NORMAL
#define SCHED_NORMAL 0
#endif

static long futex6(uint32_t *u, int op, uint32_t v, void *t, uint32_t *u2, uint32_t v3)
{ return syscall(__NR_futex, u, op, v, t, u2, v3); }

static uint32_t *inner, *park, *target;
static volatile int g_tid, g_ready, g_back, g_release;

static void dump_file(const char *what, const char *path, int maxlines)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("  %-22s OPEN FAILED (%s)\n", what, strerror(errno));
        return;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) { printf("  %-22s empty\n", what); return; }
    buf[n] = 0;
    printf("  %-22s:\n", what);
    char *sv = NULL;
    int i = 0;
    for (char *ln = strtok_r(buf, "\n", &sv); ln && i < maxlines;
         ln = strtok_r(NULL, "\n", &sv), i++)
        printf("      %s\n", ln);
}

static void observe(const char *phase)
{
    char p[64];
    printf("[o] ---- %s ----\n", phase);
    snprintf(p, sizeof p, "/proc/%d/stack", g_tid);
    dump_file("kernel stack", p, 10);
    snprintf(p, sizeof p, "/proc/%d/wchan", g_tid);
    dump_file("wchan", p, 1);
}

static void *thread_T(void *p)
{
    (void)p;
    g_tid = (int)syscall(__NR_gettid);
    *inner = 0;
    futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    g_ready = 1;

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 1;
    futex6(park, FUTEX_WAIT_REQUEUE_PI | FUTEX_CLOCK_REALTIME, 0, &ts, target, 0);
    g_back = 1;

    /* one syscall: poll stamps the low part of the dead waiter */
    struct pollfd fds[30];
    memset(fds, 0, sizeof fds);
    uint8_t *b = (uint8_t *)fds;
    *(uint64_t *)(b + 0xc8) = 0x1111111111111111ULL;
    *(uint64_t *)(b + 0xd0) = 0x2222222222222222ULL;
    *(uint64_t *)(b + 0xd8) = 0x3333333333333333ULL;
    poll(fds, 30, 0);

    while (!g_release)
        __asm__ __volatile__("yield" ::: "memory");
    return NULL;
}

static void *owner(void *p)
{
    (void)p;
    *target = 0;
    futex6(target, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    usleep(20000);
    futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    return NULL;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int do_trigger = (argc > 1 && !strcmp(argv[1], "trigger"));

    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    inner = pg; park = inner + 1; target = inner + 2;

    pthread_t t, o;
    pthread_create(&t, NULL, thread_T, NULL);
    while (!g_ready) sched_yield();
    pthread_create(&o, NULL, owner, NULL);
    usleep(40000);

    long r = futex6(park, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, target, *park);
    printf("[o] requeue=%ld errno=%d\n", r, errno);
    for (int i = 0; i < 400 && !g_back; i++)
        usleep(5000);
    printf("[o] T back=%d\n", g_back);

    observe("after stamp, before trigger");

    if (do_trigger) {
        struct sched_param sp = { .sched_priority = 10 };
        sched_setscheduler(g_tid, SCHED_FIFO, &sp);
        printf("[o] set SCHED_FIFO on T\n");
        observe("after SCHED_FIFO");
    }
    printf("[o] SURVIVED\n");
    fflush(stdout);
    g_release = 1;
    return 0;
}
