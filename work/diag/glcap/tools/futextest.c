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

static uint32_t *word;

static void *taker(void *p)
{
    (void)p;
    long r = futex6(word, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    printf("[futex] LOCK_PI in thread -> %ld errno=%d (%s)\n", r, errno, strerror(errno));
    long u = futex6(word, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
    printf("[futex] UNLOCK_PI -> %ld errno=%d\n", u, errno);
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    word = pg;
    printf("[futex] word=%p value=%u\n", word, *word);
    pthread_t t;
    pthread_create(&t, NULL, taker, NULL);
    pthread_join(t, NULL);

    /* also test WAIT_REQUEUE_PI from another thread */
    uint32_t *pi = word, *req = word + 1;
    long r = futex6(req, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    printf("[futex] main LOCK_PI(req) -> %ld errno=%d (%s)\n", r, errno, strerror(errno));
    long w = futex6(pi, FUTEX_WAIT_REQUEUE_PI, 0, NULL, req, 0);
    printf("[futex] main WAIT_REQUEUE_PI -> %ld errno=%d (%s)\n", w, errno, strerror(errno));
    return 0;
}
