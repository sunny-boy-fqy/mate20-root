/* CONTROL: trigger the walk with NO stamping at all.
 *
 * If this still faults at 0xffffff9d (= -99, EADDRNOTAVAIL), then the crash has
 * nothing to do with our MCAST payload and everything to do with the dangling
 * pi_blocked_on itself -- which changes what the next step must be.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#ifndef SCHED_NORMAL
#define SCHED_NORMAL 0
#endif
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static long futex6(uint32_t *u, int op, uint32_t v, void *t, uint32_t *u2, uint32_t v3)
{ return syscall(__NR_futex, u, op, v, t, u2, v3); }

static uint32_t *inner, *park, *target;
static volatile int g_tid, g_ready, g_back, g_release;

static void *T(void *p)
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
    while (!g_release)
        sched_yield();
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
    int trigger = (argc > 1 && !strcmp(argv[1], "trigger"));
    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    inner = pg; park = inner + 1; target = inner + 2;

    pthread_t t, o;
    pthread_create(&t, NULL, T, NULL);
    while (!g_ready) sched_yield();
    pthread_create(&o, NULL, owner, NULL);
    usleep(40000);

    errno = 0;
    long r = futex6(park, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, target, *park);
    printf("[cn] requeue=%ld errno=%d\n", r, errno);

    for (int i = 0; i < 400 && !g_back; i++)
        usleep(5000);
    printf("[cn] T back=%d (no stamping performed)\n", g_back);

    if (trigger) {
        printf("[cn] triggering sched_setattr on T...\n");
        struct { uint32_t size, pol; uint64_t fl; int32_t nice; uint32_t prio;
                 uint64_t rt, dl, per; } a;
        memset(&a, 0, sizeof a);
        a.size = sizeof a; a.pol = SCHED_NORMAL; a.nice = 19;
        syscall(__NR_sched_setattr, g_tid, &a, 0);
        printf("[cn] SURVIVED the walk (no crash)\n");
    } else {
        printf("[cn] not triggering; exiting cleanly\n");
    }
    fflush(stdout);
    g_release = 1;
    return 0;
}
