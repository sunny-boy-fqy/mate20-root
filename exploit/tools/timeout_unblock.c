/* Get the waiter thread back to userspace with a futex timeout.
 *
 * The stamp must come from the thread that owns the dangling pi_blocked_on,
 * so that thread has to return from futex() and run setsockopt() itself.
 * Signals do not appear to wake it on this vendor kernel, but an armed timeout
 * is serviced by the hrtimer path and does not depend on signal delivery.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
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
static volatile int g_tid, g_ret, g_err, g_back;

static void *T(void *p)
{
    (void)p;
    g_tid = (int)syscall(__NR_gettid);
    *inner = 0;
    futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += 2;                 /* absolute deadline */
    long r = futex6(park, FUTEX_WAIT_REQUEUE_PI | FUTEX_CLOCK_REALTIME,
                    0, &ts, target, 0);
    g_ret = (int)r; g_err = errno;
    g_back = 1;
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

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    inner = pg; park = inner + 1; target = inner + 2;

    pthread_t t, o;
    pthread_create(&t, NULL, T, NULL);
    usleep(40000);
    pthread_create(&o, NULL, owner, NULL);
    usleep(40000);

    errno = 0;
    long r = futex6(park, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, target, *park);
    printf("[to] deadlock requeue=%ld errno=%d\n", r, errno);

    for (int i = 0; i < 300 && !g_back; i++)
        usleep(10000);

    if (g_back)
        printf("[to] T RETURNED ret=%d errno=%d  <-- timeout unwound it\n",
               g_ret, g_err);
    else
        printf("[to] T still blocked after 3s\n");
    return 0;
}
