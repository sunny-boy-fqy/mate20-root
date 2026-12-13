/* Does the requeue path actually reach -EDEADLK on this kernel?
 * Prints the futex word value while the waiter is parked (it should become the
 * waiter's tid) and the requeue's return value.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static long futex6(uint32_t *u, int op, uint32_t v, void *t, uint32_t *u2, uint32_t v3)
{ return syscall(__NR_futex, u, op, v, t, u2, v3); }

static uint32_t *pi, *req;
static volatile int waiter_tid;

static void *waiter(void *p)
{
    (void)p;
    waiter_tid = (int)syscall(__NR_gettid);
    long r = futex6(pi, FUTEX_WAIT_REQUEUE_PI, 0, NULL, req, 0);
    printf("[rq] WAIT_REQUEUE_PI -> %ld errno=%d\n", r, errno);
    return NULL;
}

static void *owner(void *p)
{
    (void)p;
    *req = 0;
    long r = futex6(req, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    printf("[rq] owner LOCK_PI -> %ld errno=%d\n", r, errno);
    sleep(3);
    futex6(req, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    pi = pg; req = pi + 1;

    pthread_t o, w;
    pthread_create(&o, NULL, owner, NULL);
    usleep(50000);
    printf("[rq] after owner: req=%u pi=%u\n", *req, *pi);

    pthread_create(&w, NULL, waiter, NULL);
    usleep(50000);
    printf("[rq] waiter parked: pi=%u (tid=%d) req=%u\n", *pi, waiter_tid, *req);

    long r = futex6(pi, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, req, *pi);
    printf("[rq] CMP_REQUEUE_PI(val3=*pi) -> %ld errno=%d (%s)\n", r, errno, strerror(errno));

    sleep(1);
    long r2 = futex6(pi, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, req, 0);
    printf("[rq] CMP_REQUEUE_PI(val3=0)   -> %ld errno=%d (%s)\n", r2, errno, strerror(errno));
    return 0;
}
