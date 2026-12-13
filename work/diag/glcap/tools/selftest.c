/* Minimal, instrumented requeue against the *geometry probe's* exact thread
 * structure, printing every step so we can see where probe_in_child diverges.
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

static void *owner(void *p)
{
    (void)p;
    *req = 0;
    long r = futex6(req, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    printf("[st] owner LOCK_PI=%ld e=%d\n", r, errno);
    sleep(2);
    futex6(req, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
    return NULL;
}

static void *waiter(void *p)
{
    (void)p;
    int tid = (int)syscall(__NR_gettid);
    long r = futex6(pi, FUTEX_WAIT_REQUEUE_PI, 0, NULL, req, 0);
    printf("[st] waiter(tid=%d) WAIT=%ld e=%d\n", tid, r, errno);
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    pi = pg; req = pi + 1;

    pthread_t o, w;
    pthread_create(&o, NULL, owner, NULL);
    usleep(30000);
    printf("[st] owner held: req=%u\n", *req);
    pthread_create(&w, NULL, waiter, NULL);
    usleep(30000);
    printf("[st] waiter parked: pi=%u req=%u\n", *pi, *req);

    long r = futex6(pi, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, req, *pi);
    printf("[st] REQUEUE=%ld e=%d  pi=%u req=%u\n", r, errno, *pi, *req);
    sleep(1);
    printf("[st] after 1s: pi=%u req=%u\n", *pi, *req);
    return 0;
}
