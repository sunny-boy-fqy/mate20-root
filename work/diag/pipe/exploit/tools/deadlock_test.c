/* Reach the -EDEADLK rollback that GhostLock depends on.
 *
 * futex_requeue_pi() detects a deadlock when the proxy lock's owner is itself
 * blocked in a cycle that reaches back to the waiter.  Setup:
 *
 *   waiter W : LOCK_PI(inner)            -> W owns `inner`
 *              WAIT_REQUEUE_PI(park)      -> W blocks on `park`, target `target`
 *   owner  O : LOCK_PI(target)           -> O owns `target`
 *              LOCK_PI(inner)             -> O blocks on `inner`, owned by W
 *
 * Requeueing W's waiter onto `target` then closes the loop W -> target -> O ->
 * inner -> W, which rt_mutex_adjust_prio_chain() must report as -EDEADLK.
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
#include <unistd.h>

static long futex6(uint32_t *u, int op, uint32_t v, void *t, uint32_t *u2, uint32_t v3)
{ return syscall(__NR_futex, u, op, v, t, u2, v3); }

static uint32_t *inner, *park, *target;
static volatile int w_tid, o_tid;

static void *waiter(void *p)
{
    (void)p;
    w_tid = (int)syscall(__NR_gettid);
    *inner = 0;
    long a = futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    printf("[dl] W(%d) LOCK_PI(inner)=%ld e=%d\n", w_tid, a, errno);
    fflush(stdout);
    long b = futex6(park, FUTEX_WAIT_REQUEUE_PI, 0, NULL, target, 0);
    printf("[dl] W WAIT_REQUEUE_PI=%ld e=%d (%s)\n", b, errno, strerror(errno));
    return NULL;
}

static void *owner(void *p)
{
    (void)p;
    o_tid = (int)syscall(__NR_gettid);
    *target = 0;
    long a = futex6(target, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    printf("[dl] O(%d) LOCK_PI(target)=%ld e=%d\n", o_tid, a, errno);
    fflush(stdout);
    usleep(20000);
    /* Block O on inner, which W owns -> closes the cycle. */
    long b = futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    printf("[dl] O LOCK_PI(inner)=%ld e=%d (%s)\n", b, errno, strerror(errno));
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    inner = pg; park = inner + 1; target = inner + 2;

    pthread_t w, o;
    pthread_create(&w, NULL, waiter, NULL);
    usleep(40000);
    pthread_create(&o, NULL, owner, NULL);
    usleep(40000);
    printf("[dl] state: park=%u target=%u inner=%u\n", *park, *target, *inner);

    long r = futex6(park, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, target, *park);
    printf("[dl] CMP_REQUEUE_PI=%ld e=%d (%s)   <-- want -1/EDEADLK(35)\n",
           r, errno, strerror(errno));
    sleep(1);
    printf("[dl] survived\n");
    return 0;
}
